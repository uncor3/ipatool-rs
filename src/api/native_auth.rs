//! Native Apple Store authentication. Wire formats and ordering match Go ipatool.
use crate::{
    client::AppleClient,
    error::ClientError,
    model::Account,
    sap::{ActionSigner, assets::macos27, machine::modern_adi::ModernAdi},
    store::runtime::Runtime,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
const LIMIT: usize = 1 << 20;
const CLIENT_INFO: &str =
    "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
const MACHINE_UA: &str = "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0";
const STORE_FINISH: &str = "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish";
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    identifier: String,
    #[serde(default)]
    provisioning: Option<String>,
    #[serde(default)]
    routing_info: u64,
}
impl State {
    fn decode(encoded: Option<&[u8]>) -> Result<Self, ClientError> {
        if let Some(encoded) = encoded.filter(|v| !v.is_empty()) {
            if encoded.len() > 2 * LIMIT {
                return Err(invalid("persisted anisette state exceeds limit"));
            }
            let state: Self = serde_json::from_slice(encoded)
                .map_err(|_| invalid("invalid persisted anisette state"))?;
            if BASE64
                .decode(&state.identifier)
                .map_err(|_| invalid("invalid anisette identifier"))?
                .len()
                != 16
            {
                return Err(invalid("invalid anisette identifier"));
            }
            state.provisioning()?;
            Ok(state)
        } else {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| invalid("anisette entropy unavailable"))?;
            Ok(Self {
                identifier: BASE64.encode(id),
                provisioning: None,
                routing_info: 0,
            })
        }
    }
    fn identifier(&self) -> Result<Vec<u8>, ClientError> {
        BASE64
            .decode(&self.identifier)
            .map_err(|_| invalid("invalid anisette identifier"))
    }
    fn provisioning(&self) -> Result<Vec<u8>, ClientError> {
        let data = BASE64
            .decode(self.provisioning.as_deref().unwrap_or_default())
            .map_err(|_| invalid("invalid anisette provisioning state"))?;
        if data.len() > LIMIT {
            return Err(invalid("anisette state exceeds limit"));
        }
        Ok(data)
    }
    fn save(&self, client: &AppleClient) -> Result<(), ClientError> {
        let data = serde_json::to_vec(self).map_err(|_| invalid("encode anisette state"))?;
        client
            .credentials
            .as_ref()
            .ok_or_else(|| invalid("credential store is not configured"))?
            .store_anisette(&data)
            .map_err(|_| invalid("save Apple authentication state"))
    }
    fn identity(&self) -> Result<HeaderMap, ClientError> {
        let identifier = self.identifier()?;
        let hex = identifier
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let device = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        let mut headers = HeaderMap::new();
        insert(
            &mut headers,
            "X-Apple-I-MD-LU",
            &crate::sap::hex_digest(&identifier),
        )?;
        insert(&mut headers, "X-Mme-Device-Id", &device)?;
        insert(&mut headers, "X-MMe-Client-Info", CLIENT_INFO)?;
        Ok(headers)
    }
    fn client_identity(&self) -> Result<HeaderMap, ClientError> {
        let mut headers = self.identity()?;
        let format =
            time::format_description::parse("[year]-[month]-[day]T[hour]:[minute]:[second]Z")
                .map_err(|_| invalid("invalid anisette date format"))?;
        let now = time::OffsetDateTime::now_utc()
            .format(&format)
            .map_err(|_| invalid("anisette date unavailable"))?;
        let timezone = local_timezone();
        for (name, value) in [
            ("X-Apple-I-Client-Time", now.as_str()),
            ("X-Apple-I-SRL-NO", "0"),
            ("X-Apple-I-TimeZone", timezone.as_str()),
            ("X-Apple-Locale", "en_US"),
        ] {
            insert(&mut headers, name, value)?;
        }
        Ok(headers)
    }
    fn headers(&self, mid: &[u8], otp: &[u8]) -> Result<HeaderMap, ClientError> {
        let mut headers = self.client_identity()?;
        for (name, value) in [
            ("X-Apple-I-MD", BASE64.encode(otp)),
            ("X-Apple-I-MD-M", BASE64.encode(mid)),
            ("X-Apple-I-MD-RINFO", self.routing_info.to_string()),
        ] {
            insert(&mut headers, name, &value)?;
        }
        Ok(headers)
    }
}
// Match Go's time.Local.String(): the default location is named "Local".
// On Unix an explicit TZ selects a named TZif location; TZ="" selects UTC.
fn local_timezone() -> String {
    static TIMEZONE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        #[cfg(unix)]
        {
            unix_timezone(std::env::var("TZ").ok().as_deref())
        }
        #[cfg(not(unix))]
        {
            "Local".to_owned()
        }
    });
    TIMEZONE.clone()
}

#[cfg(unix)]
fn unix_timezone(tz: Option<&str>) -> String {
    use std::io::Read;
    fn is_timezone(path: &std::path::Path) -> bool {
        let mut magic = [0; 4];
        std::fs::File::open(path)
            .and_then(|mut file| file.read_exact(&mut magic))
            .is_ok()
            && magic == *b"TZif"
    }
    let Some(tz) = tz else {
        return if is_timezone(std::path::Path::new("/etc/localtime")) {
            "Local"
        } else {
            "UTC"
        }
        .to_owned();
    };
    let tz = tz.strip_prefix(':').unwrap_or(tz);
    if tz.is_empty() || tz == "UTC" {
        return "UTC".to_owned();
    }
    let path = std::path::Path::new(tz);
    if path.is_absolute() {
        return if is_timezone(path) {
            if tz == "/etc/localtime" { "Local" } else { tz }
        } else {
            "UTC"
        }
        .to_owned();
    }
    if path
        .components()
        .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return "UTC".to_owned();
    }
    for directory in [
        "/usr/share/zoneinfo",
        "/usr/share/lib/zoneinfo",
        "/usr/lib/locale/TZ",
        "/etc/zoneinfo",
    ] {
        if is_timezone(&std::path::Path::new(directory).join(path)) {
            return tz.to_owned();
        }
    }
    "UTC".to_owned()
}

fn invalid(message: &str) -> ClientError {
    ClientError::UnexpectedResponse(message.into())
}
fn insert(headers: &mut HeaderMap, name: &str, value: &str) -> Result<(), ClientError> {
    if value.is_empty() || value.len() > 32768 || !value.bytes().all(|v| (32..=126).contains(&v)) {
        return Err(invalid("invalid anisette header"));
    }
    let name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| invalid("invalid anisette header name"))?;
    let mut value = HeaderValue::from_str(value).map_err(|_| invalid("invalid anisette header"))?;
    value.set_sensitive(true);
    headers.insert(name, value);
    Ok(())
}
fn field(values: &plist::Dictionary, key: &str) -> Result<Vec<u8>, ClientError> {
    let data = values
        .get(key)
        .and_then(plist::Value::as_string)
        .ok_or_else(|| invalid(&format!("missing provisioning {key}")))?;
    if data.len() > 2 * LIMIT {
        return Err(invalid("provisioning value exceeds limit"));
    }
    let data = BASE64
        .decode(data.trim())
        .map_err(|_| invalid(&format!("invalid provisioning {key}")))?;
    if data.is_empty() || data.len() > LIMIT {
        return Err(invalid("invalid provisioning value size"));
    }
    Ok(data)
}
async fn bounded(response: reqwest::Response, limit: usize) -> Result<Vec<u8>, ClientError> {
    use futures_util::StreamExt;
    if response.status() != reqwest::StatusCode::OK {
        return Err(invalid(&format!(
            "provisioning returned HTTP {}",
            response.status().as_u16()
        )));
    }
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(invalid("provisioning response exceeds limit"));
    }
    let mut data = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > limit - data.len() {
            return Err(invalid("provisioning response exceeds limit"));
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}
async fn post(
    http: &reqwest::Client,
    url: &str,
    headers: &HeaderMap,
    body: &plist::Dictionary,
    content_type: &str,
    ua: &str,
) -> Result<plist::Dictionary, ClientError> {
    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, body)?;
    let response = http
        .post(url)
        .headers(headers.clone())
        .header("Accept", "*/*")
        .header("Content-Type", content_type)
        .header("User-Agent", ua)
        .header("Connection", "close")
        .timeout(std::time::Duration::from_secs(30))
        .body(xml)
        .send()
        .await?;
    let data = bounded(response, LIMIT).await?;
    plist::Value::from_reader(std::io::Cursor::new(data))?
        .into_dictionary()
        .ok_or_else(|| invalid("invalid provisioning response"))
}
async fn machine_post(
    client: &AppleClient,
    url: &str,
    state: &State,
    values: plist::Dictionary,
) -> Result<plist::Dictionary, ClientError> {
    let body = plist::Dictionary::from_iter([
        ("Header", plist::Value::Dictionary(plist::Dictionary::new())),
        ("Request", plist::Value::Dictionary(values)),
    ]);
    let headers = state.identity()?;
    let response = match post(
        &client.auth_http,
        url,
        &headers,
        &body,
        "text/x-xml-plist",
        MACHINE_UA,
    )
    .await
    {
        Ok(value) => value,
        Err(ClientError::Http(error)) if error.is_connect() => {
            // Provisioning uses Apple's private root on some systems. Fetch
            // through normal public TLS, pin the DER hash, and keep verification
            // enabled on the isolated replacement transport.
            let response = client
                .auth_http
                .get("https://www.apple.com/appleca/AppleIncRootCertificate.cer")
                .timeout(std::time::Duration::from_secs(15))
                .send()
                .await?;
            let root = bounded(response, 64 << 10).await?;
            if crate::sap::hex_digest(&root)
                != "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"
            {
                return Err(invalid(
                    "Apple provisioning root does not match pinned certificate",
                ));
            }
            let certificate = reqwest::Certificate::from_der(&root)?;
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(certificate)
                .build()?;
            post(&http, url, &headers, &body, "text/x-xml-plist", MACHINE_UA).await?
        }
        Err(error) => return Err(error),
    };
    response
        .get("Response")
        .and_then(plist::Value::as_dictionary)
        .cloned()
        .ok_or_else(|| invalid("missing provisioning envelope"))
}
async fn general_headers(
    client: &AppleClient,
    state: &mut State,
) -> Result<HeaderMap, ClientError> {
    state.provisioning = None;
    state.routing_info = 0;
    let bundle = macos27::load_adi().await?;
    let identifier = state.identifier()?;
    let adi = ModernAdi::open(client, &bundle, &identifier, &[]).await?;
    let start = machine_post(
        client,
        "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning",
        state,
        plist::Dictionary::new(),
    )
    .await?;
    let spim = field(&start, "spim")?;
    let (adi, cpim, session) = tokio::task::spawn_blocking(move || {
        let (cpim, session) = adi.start_provisioning(u64::MAX - 1, &spim)?;
        Ok::<_, ClientError>((adi, cpim, session))
    })
    .await
    .map_err(|_| invalid("ADI worker failed"))??;
    let finish = machine_post(
        client,
        "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning",
        state,
        plist::Dictionary::from_iter([("cpim", plist::Value::String(BASE64.encode(cpim)))]),
    )
    .await?;
    let setting = field(&finish, "ptm")?;
    let key = field(&finish, "tk")?;
    state.routing_info = finish
        .get("X-Apple-I-MD-RINFO")
        .and_then(plist::Value::as_string)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("invalid anisette routing information"))?;
    let (database, mid, otp) = tokio::task::spawn_blocking(move || {
        adi.end_provisioning(session, &setting, &key)?;
        let (mid, otp) = adi.request_otp(u64::MAX - 1)?;
        Ok::<_, ClientError>((adi.state()?, mid, otp))
    })
    .await
    .map_err(|_| invalid("ADI worker failed"))??;
    state.provisioning = Some(BASE64.encode(database));
    state.headers(&mid, &otp)
}
async fn amd_headers(
    client: &AppleClient,
    state: &mut State,
    endpoint: &Url,
) -> Result<HeaderMap, ClientError> {
    let database = state.provisioning()?;
    if database.is_empty() {
        return Err(invalid(
            "Store anisette state is not provisioned; sign in again (ipatool-rs auth login)",
        ));
    }
    let bundle = macos27::load_adi().await?;
    let identifier = state.identifier()?;
    let adi = Arc::new(ModernAdi::open(client, &bundle, &identifier, &database).await?);
    let image = bundle.base.apple_media_services;
    let identity = crate::guid::MachineIdentity {
        guid: client.guid().into(),
        hardware_id: client.hardware_id().to_vec(),
    };
    let cache = client.cache_dir().to_owned();
    let handle = tokio::runtime::Handle::current();
    let hardware = client.hardware_id().to_vec();
    let endpoint = endpoint.to_string();
    let (headers, database) = tokio::task::spawn_blocking(move || {
        let client = AppleClient::new(identity, None, cache)?;
        let mut framework = handle.block_on(Runtime::open(&client, &image))?;
        let handler = adi.clone();
        let headers = framework.store_amd_headers(
            &endpoint,
            &hardware,
            Arc::new(move |service, request| {
                if service != "com.apple.adid" {
                    return Err(invalid("unsupported Store AMD XPC service"));
                }
                handler.exchange_xpc(request)
            }),
        )?;
        Ok::<_, ClientError>((headers, adi.state()?))
    })
    .await
    .map_err(|_| invalid("Store AMD worker failed"))??;
    state.provisioning = Some(BASE64.encode(database));
    Ok(headers)
}
async fn store_provision(
    client: &AppleClient,
    state: &mut State,
    challenge: &str,
    headers: &HeaderMap,
) -> Result<(), ClientError> {
    tracing::info!("starting local Store provisioning");
    let spim = BASE64
        .decode(challenge.trim())
        .map_err(|_| invalid("invalid Store provisioning challenge"))?;
    if spim.is_empty() || spim.len() > LIMIT {
        return Err(invalid("invalid Store provisioning challenge size"));
    }
    let bundle = macos27::load_adi().await?;
    let identifier = state.identifier()?;
    let adi = ModernAdi::open(client, &bundle, &identifier, &[]).await?;
    let (mut adi, cpim, session) = tokio::task::spawn_blocking(move || {
        let (cpim, session) = adi.start_provisioning(u64::MAX, &spim)?;
        Ok::<_, ClientError>((adi, cpim, session))
    })
    .await
    .map_err(|_| invalid("ADI worker failed"))??;
    let kbsync = crate::sap::machine::kbsync::generate(client, u64::MAX - 1).await?;
    let payload = plist::Dictionary::from_iter([
        ("clientData", plist::Value::String(BASE64.encode(cpim))),
        ("kbsync", plist::Value::String(BASE64.encode(kbsync))),
    ]);
    let identity = without_proof(state, headers)?;
    tracing::info!("submitting Store provisioning result");
    let result = post(
        &client.auth_http,
        STORE_FINISH,
        &identity,
        &payload,
        "application/x-apple-plist",
        crate::client::USER_AGENT,
    )
    .await?;
    let setting = field(&result, "settingInfo")?;
    let key = field(&result, "transportKey")?;
    let keybag = match result.get("keybag") {
        Some(plist::Value::Data(data)) => data.clone(),
        Some(plist::Value::String(data)) => BASE64
            .decode(data)
            .map_err(|_| invalid("invalid Store keybag"))?,
        _ => Vec::new(),
    };
    if keybag.len() > LIMIT {
        return Err(invalid("Store keybag exceeds limit"));
    }
    let hardware = client.hardware_id().to_vec();
    let database = tokio::task::spawn_blocking(move || {
        adi.end_provisioning(session, &setting, &key)?;
        if !keybag.is_empty() {
            adi.import_keybag(&hardware, &keybag)?;
        }
        adi.state()
    })
    .await
    .map_err(|_| invalid("ADI worker failed"))??;
    state.provisioning = Some(BASE64.encode(database));
    Ok(())
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn login(
    client: &AppleClient,
    email: &str,
    password: &str,
    code: Option<&str>,
    endpoint: &Url,
    signer: Option<Arc<dyn ActionSigner>>,
) -> Result<Account, ClientError> {
    let encoded = client
        .credentials
        .as_ref()
        .ok_or_else(|| invalid("credential store is not configured"))?
        .load_anisette()
        .map_err(|_| invalid("read Apple authentication state"))?;
    let mut state = State::decode(encoded.as_deref())?;
    if encoded.is_some()
        && let Ok(headers) = amd_headers(client, &mut state, endpoint).await
    {
        tracing::debug!("reusing saved Store validation proof");
        state.save(client)?;
        // Go returns this login result directly, including machine-action errors.
        return super::auth::login_with_headers(
            client, email, password, code, endpoint, signer, &headers,
        )
        .await;
    }
    tracing::info!("preparing general machine validation");
    let headers = general_headers(client, &mut state).await?;
    state.save(client)?;
    let first = super::auth::login_with_headers(
        client,
        email,
        password,
        code,
        endpoint,
        signer.clone(),
        &headers,
    )
    .await;
    // Apple also sends SP directly for fresh identities. Handle that challenge
    // through the same provisioning path as RP followed by SP, without a reset retry.
    let identity = without_proof(&state, &headers)?;
    let outcome = resolve_machine_action(first, || {
        super::auth::login_with_headers(
            client,
            email,
            password,
            code,
            endpoint,
            signer.clone(),
            &identity,
        )
    })
    .await?;
    let challenge = match outcome {
        LoginOutcome::Authenticated(account) => return Ok(account),
        LoginOutcome::Provision(challenge) => challenge,
    };
    tracing::info!("Apple requested Store provisioning");
    store_provision(client, &mut state, challenge.expose_secret(), &headers).await?;
    state.save(client)?;
    let proof = amd_headers(client, &mut state, endpoint).await?;
    state.save(client)?;
    tracing::info!("Store provisioning complete; retrying sign-in");
    super::auth::login_with_headers(client, email, password, code, endpoint, signer, &proof).await
}
enum LoginOutcome {
    Authenticated(Account),
    Provision(secrecy::SecretString),
}
async fn resolve_machine_action<F, Fut>(
    first: Result<Account, ClientError>,
    retry: F,
) -> Result<LoginOutcome, ClientError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Account, ClientError>>,
{
    let result = match first {
        Err(ClientError::AuthenticationMachineAction { action, .. }) if action == "RP" => {
            tracing::info!("Apple requested proof reset; retrying with device identity");
            retry().await
        }
        other => other,
    };
    match result {
        Ok(account) => Ok(LoginOutcome::Authenticated(account)),
        Err(ClientError::AuthenticationMachineAction { action, data }) if action == "SP" => {
            Ok(LoginOutcome::Provision(data))
        }
        Err(error) => Err(error),
    }
}
fn without_proof(state: &State, headers: &HeaderMap) -> Result<HeaderMap, ClientError> {
    // Include identity even when the first request used only a saved AMD proof.
    let mut identity = state.client_identity()?;
    identity.extend(headers.clone());
    for name in [
        "X-Apple-I-MD",
        "X-Apple-I-MD-M",
        "X-Apple-I-MD-RINFO",
        "X-Apple-AMD",
        "X-Apple-AMD-M",
    ] {
        identity.remove(name);
    }
    Ok(identity)
}
pub(crate) async fn commerce_proof(
    client: &AppleClient,
    endpoint: &Url,
) -> Result<HeaderMap, ClientError> {
    if !commerce_url(endpoint) {
        return Err(invalid("Store AMD commerce endpoint is not allowlisted"));
    }
    let _guard = client.auth_state.lock().await;
    let encoded = client
        .credentials
        .as_ref()
        .ok_or_else(|| invalid("credential store is not configured"))?
        .load_anisette()
        .map_err(|_| invalid("read Store authentication state"))?;
    let mut state = State::decode(encoded.as_deref())?;
    let headers = amd_headers(client, &mut state, endpoint).await?;
    state.save(client)?;
    Ok(headers)
}
fn commerce_url(url: &Url) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port().is_some_and(|p| p != 443)
        || url.path().contains('%')
    {
        return false;
    }
    let pairs = url.query_pairs().collect::<Vec<_>>();
    if pairs.len() != 1 || pairs[0].0 != "guid" || pairs[0].1.is_empty() {
        return false;
    }
    let host = url.host_str().unwrap_or_default();
    if host == "downloaddispatch.itunes.apple.com" {
        [
            "/WebObjects/DownloadDispatch.woa/wa/ent/download",
            "/r/redownload",
            "/up/updateProduct",
        ]
        .contains(&url.path())
    } else {
        super::storefront::buy_host(host)
            && url.path() == "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    #[tokio::test]
    async fn provisioning_posts_xml_and_rejects_oversized_results() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for oversized in [false, true] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let (header_end, length) = loop {
                    let mut bytes = [0; 2048];
                    let n = stream.read(&mut bytes).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&bytes[..n]);
                    if let Some(end) = request.windows(4).position(|s| s == b"\r\n\r\n") {
                        let headers = std::str::from_utf8(&request[..end]).unwrap();
                        assert!(headers.contains("content-type: application/x-apple-plist"));
                        assert!(headers.contains("x-fixture: identity"));
                        let length = headers
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .unwrap()
                            .parse::<usize>()
                            .unwrap();
                        break (end + 4, length);
                    }
                };
                while request.len() < header_end + length {
                    let mut bytes = [0; 2048];
                    let n = stream.read(&mut bytes).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&bytes[..n]);
                }
                let body = plist::Value::from_reader(std::io::Cursor::new(&request[header_end..]))
                    .unwrap();
                assert_eq!(
                    body.as_dictionary().unwrap()["clientData"].as_string(),
                    Some("c3ludGhldGlj")
                );
                if oversized {
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        LIMIT + 1
                    )
                    .unwrap();
                } else {
                    let body=b"<plist version=\"1.0\"><dict><key>settingInfo</key><string>c2V0dGluZw==</string><key>transportKey</key><string>a2V5</string></dict></plist>";
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    stream.write_all(body).unwrap();
                }
            }
        });
        let mut headers = HeaderMap::new();
        insert(&mut headers, "x-fixture", "identity").unwrap();
        let body = plist::Dictionary::from_iter([(
            "clientData",
            plist::Value::String("c3ludGhldGlj".into()),
        )]);
        let client = AppleClient::for_tests();
        let url = format!("http://{address}/finish");
        let result = post(
            &client.auth_http,
            &url,
            &headers,
            &body,
            "application/x-apple-plist",
            "fixture",
        )
        .await
        .unwrap();
        assert_eq!(field(&result, "settingInfo").unwrap(), b"setting");
        assert_eq!(field(&result, "transportKey").unwrap(), b"key");
        assert!(
            post(
                &client.auth_http,
                &url,
                &headers,
                &body,
                "application/x-apple-plist",
                "fixture"
            )
            .await
            .is_err()
        );
        server.join().unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn timezone_labels_follow_go_local_location_names() {
        assert_eq!(unix_timezone(Some("")), "UTC");
        assert_eq!(unix_timezone(Some("UTC")), "UTC");
        assert_eq!(unix_timezone(Some("not-a-real-timezone")), "UTC");
        assert_eq!(unix_timezone(Some("../etc/passwd")), "UTC");
        if std::path::Path::new("/usr/share/zoneinfo/America/New_York").exists() {
            assert_eq!(unix_timezone(Some("America/New_York")), "America/New_York");
            assert_eq!(unix_timezone(Some(":America/New_York")), "America/New_York");
        }
    }

    fn action(name: &str) -> Result<Account, ClientError> {
        Err(ClientError::AuthenticationMachineAction {
            action: name.into(),
            data: secrecy::SecretString::from("synthetic-challenge"),
        })
    }
    #[tokio::test]
    async fn direct_sp_starts_provisioning_without_a_reset_retry() {
        let outcome = resolve_machine_action(action("SP"), || async {
            panic!("direct SP must provision without an RP retry")
        })
        .await
        .unwrap();
        assert!(matches!(outcome, LoginOutcome::Provision(data)
            if data.expose_secret() == "synthetic-challenge"));
    }
    #[tokio::test]
    async fn rp_then_sp_starts_provisioning_after_one_retry() {
        let calls = std::cell::Cell::new(0);
        let outcome = resolve_machine_action(action("RP"), || async {
            calls.set(calls.get() + 1);
            action("SP")
        })
        .await
        .unwrap();
        assert!(matches!(outcome, LoginOutcome::Provision(_)));
        assert_eq!(calls.get(), 1);
    }
    #[tokio::test]
    async fn repeated_rp_and_ordinary_errors_do_not_loop() {
        let error = resolve_machine_action(action("RP"), || async { action("RP") })
            .await
            .err()
            .unwrap();
        assert!(
            matches!(error,ClientError::AuthenticationMachineAction{action,..} if action=="RP")
        );
        let error = resolve_machine_action(
            Err(ClientError::Store(
                crate::error::StoreError::AuthCodeRequired,
            )),
            || async { panic!("2FA belongs to the caller") },
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(
            error,
            ClientError::Store(crate::error::StoreError::AuthCodeRequired)
        ));
        let outcome = resolve_machine_action(Ok(Account::default()), || async {
            panic!("success must not retry")
        })
        .await
        .unwrap();
        assert!(matches!(outcome, LoginOutcome::Authenticated(_)));
    }
    #[test]
    fn proof_reset_preserves_identity_and_removes_both_proof_types() {
        let state = State::decode(None).unwrap();
        let mut headers = state.headers(b"mid", b"otp").unwrap();
        insert(&mut headers, "X-Apple-AMD", "old-proof").unwrap();
        insert(&mut headers, "X-Apple-AMD-M", "old-machine-proof").unwrap();
        let identity = without_proof(&state, &headers).unwrap();
        for name in [
            "X-Apple-I-MD",
            "X-Apple-I-MD-M",
            "X-Apple-I-MD-RINFO",
            "X-Apple-AMD",
            "X-Apple-AMD-M",
        ] {
            assert!(!identity.contains_key(name));
        }
        for name in [
            "X-Apple-I-MD-LU",
            "X-Mme-Device-Id",
            "X-MMe-Client-Info",
            "X-Apple-I-Client-Time",
        ] {
            assert_eq!(identity[name], headers[name]);
        }
        let from_saved = without_proof(&state, &HeaderMap::new()).unwrap();
        assert_eq!(from_saved["X-Mme-Device-Id"], identity["X-Mme-Device-Id"]);
    }
    #[test]
    fn state_matches_go_json_and_rejects_invalid_identity() {
        let state=State::decode(Some(br#"{"Identifier":"AAECAwQFBgcICQoLDA0ODw==","Provisioning":null,"RoutingInfo":17106176}"#)).unwrap();
        assert_eq!(state.identifier().unwrap(), (0..16).collect::<Vec<_>>());
        let headers = state.identity().unwrap();
        assert_eq!(
            headers["X-Mme-Device-Id"],
            "00010203-0405-0607-0809-0a0b0c0d0e0f"
        );
        let encoded = serde_json::to_value(state).unwrap();
        assert_eq!(encoded["RoutingInfo"], 17106176);
        assert!(encoded.get("Identifier").is_some());
        assert!(State::decode(Some(br#"{"Identifier":"AA=="}"#)).is_err());
    }
    #[test]
    fn provisioning_and_header_validation_is_bounded() {
        let values = plist::Dictionary::from_iter([("spim", plist::Value::String("???".into()))]);
        assert!(field(&values, "spim").is_err());
        let mut headers = HeaderMap::new();
        assert!(insert(&mut headers, "x-proof", "secret\r\ninjected: yes").is_err());
    }
}

#[cfg(test)]
mod future_tests {
    use super::*;
    #[test]
    fn native_auth_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let client = AppleClient::for_tests();
        let url = Url::parse("https://auth.itunes.apple.com/auth/v1/native/fast").unwrap();
        assert_send(login(
            &client,
            "fixture@example.com",
            "synthetic",
            None,
            &url,
            None,
        ));
    }
}
