//! AppleMediaServices type-2 Store proof and its virtual XPC transport.
use super::*;
pub(super) const ADAPTERS: &[(u64, &str)] = &[
    (0x180574a18, "dictionary"),
    (0x180553470, "setData"),
    (0x180553a00, "getData"),
    (0x18054c6b8, "zero"),
    (0x180554c88, "connection"),
    (0x180554dac, "event"),
    (0x1805550b4, "zero"),
    (0x180556440, "send"),
    (0x184e50b38, "notify"),
    (0x184e51370, "changed"),
    (0x18073bc1c, "zero"),
    (0x18071bec4, "time"),
];
pub(crate) type XpcHandler = Arc<dyn Fn(&str, &[u8]) -> Result<Vec<u8>, ClientError> + Send + Sync>;
impl Runtime {
    pub(crate) fn store_amd_headers(
        &mut self,
        endpoint: &str,
        hardware: &[u8],
        handler: XpcHandler,
    ) -> Result<reqwest::header::HeaderMap, ClientError> {
        let url = url::Url::parse(endpoint).map_err(|_| failure("invalid Store AMD endpoint"))?;
        if url.scheme() != "https" || url.host_str().is_none() || hardware.len() != 6 {
            return Err(failure("invalid Store AMD identity or endpoint"));
        }
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| failure("Store state poisoned"))?;
            state.hardware_id = hardware.to_vec();
            state.xpc_handler = Some(handler);
        }
        self.install_amd_adapter()?;
        let url = self.new_object("NSURL", Value::String(endpoint.into()))?;
        let request = self.invoke(
            self.class_address("NSURLRequest")?,
            "requestWithURL:",
            &[url],
        )?;
        let result = self.invoke(
            self.class_address("AMSAnisette")?,
            "_headersForRequest:account:type:",
            &[request, 0, 2],
        )?;
        let exported = self.export(result)?;
        let dict = exported
            .as_dictionary()
            .ok_or_else(|| failure("Store returned no AMD proof"))?;
        let mut headers = reqwest::header::HeaderMap::new();
        for key in ["X-Apple-AMD", "X-Apple-AMD-M"] {
            let value = dict
                .get(key)
                .and_then(plist::Value::as_string)
                .filter(|v| {
                    !v.is_empty() && v.len() <= 8192 && v.bytes().all(|b| (32..=126).contains(&b))
                })
                .ok_or_else(|| failure("Store returned incomplete AMD proof"))?;
            let name = reqwest::header::HeaderName::from_bytes(key.as_bytes())
                .map_err(|_| failure("invalid proof header"))?;
            let mut value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|_| failure("invalid AMD proof"))?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        Ok(headers)
    }
    fn install_amd_adapter(&mut self) -> Result<(), ClientError> {
        let guest = self.engine.guest();
        let mut s = self
            .state
            .lock()
            .map_err(|_| failure("Store state poisoned"))?;
        for &(address, operation) in ADAPTERS {
            // These addresses belong to mapped profile pages. Never replace a
            // page with fresh memory: it also contains other imported routines.
            guest.mem_write(address, &0xd65f03c0u32.to_le_bytes())?;
            s.host_calls.insert(
                address,
                Arc::new(move |s, g| {
                    let value = match operation {
                        "dictionary" => {
                            s.new_object(g, "HostXPCDictionary", Value::Dictionary(HashMap::new()))?
                        }
                        "setData" => {
                            let object = s.arg(g, 0)?;
                            let key = s.cstring(g, s.arg(g, 1)?)?;
                            let p = s.arg(g, 2)?;
                            let n = s.arg(g, 3)?;
                            if n > 1 << 20 {
                                return Err(failure("XPC data exceeds limit"));
                            }
                            let data = s.new_object(
                                g,
                                "NSData",
                                Value::Bytes(g.mem_read(p, n as usize)?),
                            )?;
                            let Value::Dictionary(dict) = &mut s
                                .objects
                                .get_mut(&object)
                                .ok_or_else(|| failure("missing XPC dictionary"))?
                                .value
                            else {
                                return Err(failure("invalid XPC dictionary"));
                            };
                            dict.insert(key, data);
                            0
                        }
                        "getData" => {
                            let object = s.arg(g, 0)?;
                            let key = s.cstring(g, s.arg(g, 1)?)?;
                            let out = s.arg(g, 2)?;
                            let data = if let Some(Object {
                                value: Value::Dictionary(dict),
                                ..
                            }) = s.objects.get(&object)
                            {
                                dict.get(&key).and_then(|v| s.objects.get(v)).and_then(|o| {
                                    if let Value::Bytes(bytes) = &o.value {
                                        Some(bytes.clone())
                                    } else {
                                        None
                                    }
                                })
                            } else {
                                None
                            };
                            if let Some(data) = data {
                                let p = s.alloc(data.len().max(1) as u64)?;
                                if !data.is_empty() {
                                    g.mem_write(p, &data)?;
                                }
                                if out != 0 {
                                    write64(g, out, data.len() as u64)?;
                                }
                                p
                            } else {
                                if out != 0 {
                                    write64(g, out, 0)?;
                                }
                                0
                            }
                        }
                        "connection" => {
                            let name = s.cstring(g, s.arg(g, 0)?)?;
                            s.new_object(g, "HostXPCConnection", Value::String(name))?
                        }
                        "event" => 0,
                        "send" => {
                            let connection = s.arg(g, 0)?;
                            let message = s.arg(g, 1)?;
                            let service = s.string(connection)?;
                            let Object {
                                value: Value::Dictionary(dict),
                                ..
                            } = s
                                .objects
                                .get(&message)
                                .ok_or_else(|| failure("missing XPC message"))?
                            else {
                                return Err(failure("invalid XPC message"));
                            };
                            let data = dict
                                .get("data")
                                .and_then(|v| s.objects.get(v))
                                .and_then(|o| {
                                    if let Value::Bytes(bytes) = &o.value {
                                        Some(bytes.clone())
                                    } else {
                                        None
                                    }
                                })
                                .ok_or_else(|| failure("missing XPC payload"))?;
                            let reply = s
                                .xpc_handler
                                .as_ref()
                                .ok_or_else(|| failure("AMD XPC service unavailable"))?
                                .clone()(&service, &data)?;
                            if reply.is_empty() || reply.len() > 1 << 20 {
                                return Err(failure("invalid AMD XPC reply"));
                            }
                            let data = s.new_object(g, "NSData", Value::Bytes(reply))?;
                            s.new_object(
                                g,
                                "HostXPCDictionary",
                                Value::Dictionary(HashMap::from([("data".into(), data)])),
                            )?
                        }
                        "notify" | "changed" => {
                            let out = s.arg(g, 1)?;
                            if out != 0 {
                                write64(g, out, u64::from(operation == "notify"))?;
                            }
                            0
                        }
                        "time" => {
                            let out = s.arg(g, 0)?;
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_err(|_| failure("clock unavailable"))?;
                            if out != 0 {
                                write64(g, out, now.as_secs())?;
                                write64(g, out + 8, now.subsec_micros() as u64)?;
                            }
                            0
                        }
                        _ => 0,
                    };
                    s.set(g, value)
                }),
            );
        }
        Ok(())
    }
}

fn write64(g: Guest<'_>, p: u64, v: u64) -> Result<(), ClientError> {
    g.mem_write(p, &v.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires pinned public framework cache; synthetic XPC handler, no network or credentials"]
    async fn cached_store_amd_reaches_local_daemon() {
        let bundle = crate::sap::assets::macos27::load_verified(
            &crate::sap::assets::macos27::cache_directory().unwrap(),
        )
        .unwrap();
        let mut runtime = Runtime::open(&AppleClient::for_tests(), &bundle.apple_media_services)
            .await
            .unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = calls.clone();
        let result = runtime.store_amd_headers(
            "https://auth.itunes.apple.com/auth/v1/native/fast",
            &[0, 1, 2, 3, 4, 5],
            Arc::new(move |service, request| {
                assert_eq!(service, "com.apple.adid");
                assert!(!request.is_empty());
                assert!(request.len() <= 1 << 20);
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(failure("synthetic unprovisioned ADI service"))
            }),
        );
        assert!(result.is_err());
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "{}",
            result.unwrap_err()
        );
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires pinned public frameworks; synthetic native-auth responses and signing"]
    async fn cached_native_auth_preserves_machine_actions() {
        struct Signer;
        impl crate::sap::ActionSigner for Signer {
            fn sign(&self, _: &[u8]) -> Result<Vec<u8>, ClientError> {
                Ok(vec![1, 2, 3])
            }
        }
        let bundle = crate::sap::assets::macos27::load_verified(
            &crate::sap::assets::macos27::cache_directory().unwrap(),
        )
        .unwrap();
        for action in ["RP", "SP"] {
            let mut runtime =
                Runtime::open(&AppleClient::for_tests(), &bundle.apple_media_services)
                    .await
                    .unwrap();
            let parameters = plist::Dictionary::from_iter([
                (
                    "appleId",
                    plist::Value::String("fixture@example.com".into()),
                ),
                (
                    "password",
                    plist::Value::String("synthetic-password".into()),
                ),
            ]);
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("X-Apple-AMD", "fixture-proof".parse().unwrap());
            let response = runtime
                .execute(Request {
                    url: "https://auth.itunes.apple.com/auth/v1/native/fast"
                        .parse()
                        .unwrap(),
                    method: reqwest::Method::POST,
                    operation: "authenticate".into(),
                    format: "plist",
                    headers,
                    parameters: Some(parameters),
                    body: vec![],
                    bag: None,
                    hardware_id: vec![0, 1, 2, 3, 4, 5],
                    signer: Some(Arc::new(Signer)),
                    stream: false,
                    raw: false,
                    no_redirects: true,
                    transport: Arc::new(move |request| {
                        assert_eq!(request.url().path(), "/auth/v1/native/fast");
                        assert_eq!(request.headers()["X-Apple-AMD"], "fixture-proof");
                        assert_eq!(request.headers()["X-Apple-ActionSignature"], "AQID");
                        let mut headers = reqwest::header::HeaderMap::new();
                        headers.insert("X-Apple-AMD-Action", action.parse().unwrap());
                        headers.insert("X-Apple-AMD-Data", "c3ludGhldGlj".parse().unwrap());
                        Ok(Response {
                            status: reqwest::StatusCode::UNAUTHORIZED,
                            headers,
                            body: vec![],
                            stream: None,
                        })
                    }),
                })
                .unwrap();
            assert_eq!(response.status, reqwest::StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers["X-Apple-AMD-Action"], action);
            assert_eq!(response.headers["X-Apple-AMD-Data"], "c3ludGhldGlj");
        }
    }
}
