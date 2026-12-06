//! macOS 27 ADI and FairPlay daemon bridge, ported from Go ipatool (MIT).
use super::*;
use shims::modern::Services;
const ADID_BASE: u64 = 0x2000_0000_0000;
const FAIRPLAY_BASE: u64 = 0x6000_0000_0000;
const KERNEL_BASE: u64 = 0x7000_0000_0510;
const COMMERCE: u64 = kbsync::STORE_AGENT_BASE;
const STATE_PATH: &str = "/var/db/fpsd/adi/adi.pb";
const MAX_DATA: usize = 1 << 20;
fn invalid(s: &str) -> ClientError {
    ClientError::Sap(s.into())
}
fn status(code: u64, operation: &str) -> Result<(), ClientError> {
    if code as i32 == 0 {
        Ok(())
    } else {
        Err(invalid(&format!("{operation}: status {}", code as i32)))
    }
}
impl Machine {
    fn services<T>(
        &self,
        f: impl FnOnce(&mut Services) -> Result<T, ClientError>,
    ) -> Result<T, ClientError> {
        let services = self
            .lock()?
            .services
            .clone()
            .ok_or_else(|| invalid("modern guest services unavailable"))?;
        let mut guard = services
            .lock()
            .map_err(|_| invalid("modern guest services poisoned"))?;
        f(&mut guard.modern)
    }
}
pub struct ModernAdi {
    runtime: Arc<Machine>,
    daemon: Arc<Machine>,
    // Retain both guests while the weak Mach callback is installed.
    _fairplay: Arc<Machine>,
    _kernel: Arc<Machine>,
    daemon_handler: u64,
    store_global: u32,
}
impl ModernAdi {
    pub async fn open(
        client: &AppleClient,
        bundle: &crate::sap::assets::macos27::AdiBundle,
        identifier: &[u8],
        state: &[u8],
    ) -> Result<Self, ClientError> {
        let uuid: [u8; 16] = identifier
            .try_into()
            .map_err(|_| invalid("ADI host UUID must be 16 bytes"))?;
        if state.len() > MAX_DATA {
            return Err(invalid("ADI state exceeds limit"));
        }
        let runtime = Arc::new(
            Machine::open_macos27_extended(client, &bundle.base, true, &[], true, false).await?,
        );
        let daemon = Arc::new(
            Machine::open_macos27_extended(
                client,
                &bundle.base,
                false,
                &[("adid", &bundle.adid, ADID_BASE, 0)],
                true,
                true,
            )
            .await?,
        );
        let fairplay = Arc::new(
            Machine::open_macos27_extended(
                client,
                &bundle.base,
                false,
                &[("fairplayd", &bundle.fairplayd, FAIRPLAY_BASE, 0)],
                true,
                true,
            )
            .await?,
        );
        let kernel = Arc::new(
            Machine::open_macos27_extended(
                client,
                &bundle.base,
                false,
                &[(
                    "FairPlayIOKit",
                    &bundle.kext,
                    KERNEL_BASE,
                    0xfffffe0007004000,
                )],
                true,
                false,
            )
            .await?,
        );
        for machine in [&runtime, &daemon, &fairplay, &kernel] {
            machine.services(|s| {
                s.host_uuid = uuid;
                Ok(())
            })?;
        }
        if !state.is_empty() {
            daemon.services(|s| {
                s.files.insert(STATE_PATH.into(), state.to_vec());
                Ok(())
            })?;
        }
        let weak = Arc::downgrade(&fairplay);
        kernel.services(|s| {
            s.mach_rpc = Some(Arc::new(move |request, capacity| {
                let fairplay = weak
                    .upgrade()
                    .ok_or_else(|| invalid("FairPlay daemon closed"))?;
                let (callback, info) = fairplay.services(|s| {
                    s.mach_reply.clear();
                    Ok((s.mach_callback, s.mach_info))
                })?;
                if callback == 0 {
                    return Err(invalid("FairPlay daemon installed no Mach callback"));
                }
                let mut inner = fairplay.lock()?;
                inner.begin_call();
                let pointer = inner.scratch(Some(request), request.len().max(capacity) as u64)?;
                inner.invoke(callback, &[u64::MAX, pointer, request.len() as u64, info])?;
                drop(inner);
                fairplay.services(|s| {
                    if s.mach_reply.is_empty() {
                        Err(invalid("FairPlay daemon returned no Mach reply"))
                    } else {
                        Ok(s.mach_reply.clone())
                    }
                })
            }));
            Ok(())
        })?;
        let context = {
            let mut inner = kernel.lock()?;
            inner.begin_call();
            inner.invoke(KERNEL_BASE + 0x2bca984, &[])?;
            status(
                inner.invoke(KERNEL_BASE + 0x2c67e50, &[])?,
                "set up FairPlay kernel",
            )?;
            let out = inner.scratch(None, 8)?;
            let services = inner.services.clone().unwrap();
            let task = {
                let mut services = services
                    .lock()
                    .map_err(|_| invalid("kernel state poisoned"))?;
                shims::memory::allocate(&mut services, 0x1000)?
            };
            inner.engine.guest().mem_write(task, &[0; 0x1000])?;
            status(
                inner.invoke(KERNEL_BASE + 0x2bca714, &[0, out, 0, task])?,
                "initialize FairPlay kernel",
            )?;
            let context = shims::read_u64(&inner.engine.guest(), out)?;
            if context == 0 {
                return Err(invalid("FairPlay kernel returned no context"));
            }
            context
        };
        let kernel_bridge = kernel.clone();
        let handler: shims::modern::FairPlayHandler = Arc::new(move |input, indirect, capacity| {
            let mut inner = kernel_bridge.lock()?;
            inner.begin_call();
            if shims::read_u64(&inner.engine.guest(), KERNEL_BASE + 0xb8c028)?
                != KERNEL_BASE + 0x2c66248
            {
                return Err(invalid("FairPlay kernel stack probe mismatch"));
            }
            let message = inner.scratch(Some(indirect), indirect.len() as u64)?;
            let code = inner.invoke(
                KERNEL_BASE + 0x2cf978c,
                &[message, indirect.len() as u64, context],
            )? as i32;
            let updated = inner.engine.guest().mem_read(message, indirect.len())?;
            Ok((input[..input.len().min(capacity)].to_vec(), updated, code))
        });
        for machine in [&runtime, &daemon, &fairplay] {
            let handler = handler.clone();
            machine.services(|s| {
                s.fairplay = Some(handler);
                Ok(())
            })?;
        }
        fairplay
            .lock()?
            .invoke(FAIRPLAY_BASE + 0x332040, &[0, 0, 0])?;
        // A daemon entry point deliberately stops at CFRunLoopRun. Other stops
        // remain errors; only the captured listener permits initialization.
        let entry = daemon.lock()?.invoke(ADID_BASE + 0x11180, &[0, 0, 0, 0]);
        let listener = daemon.services(|s| Ok(s.xpc_event))?;
        if listener == 0 {
            entry?;
            return Err(invalid("ADI daemon installed no listener"));
        }
        let connection = daemon.services(|s| s.object(None))?;
        Self::block(&daemon, listener, connection)?;
        let daemon_handler = daemon.services(|s| Ok(s.xpc_event))?;
        if daemon_handler == listener || daemon_handler == 0 {
            return Err(invalid("ADI daemon installed no request handler"));
        }
        Ok(Self {
            runtime,
            daemon,
            _fairplay: fairplay,
            _kernel: kernel,
            daemon_handler,
            store_global: 0,
        })
    }
    fn block(machine: &Machine, block: u64, argument: u64) -> Result<(), ClientError> {
        let mut inner = machine.lock()?;
        let handler = shims::read_u64(&inner.engine.guest(), block + 16)?;
        inner.invoke(handler, &[block, argument])?;
        Ok(())
    }
    pub fn exchange_xpc(&self, request: &[u8]) -> Result<Vec<u8>, ClientError> {
        if request.is_empty() || request.len() > MAX_DATA {
            return Err(invalid("invalid ADI XPC request size"));
        }
        let object = self.daemon.services(|s| {
            s.xpc_reply = None;
            s.object(Some(request.to_vec()))
        })?;
        Self::block(&self.daemon, self.daemon_handler, object)?;
        self.daemon.services(|s| {
            s.xpc_reply
                .clone()
                .filter(|r| !r.is_empty() && r.len() <= MAX_DATA)
                .ok_or_else(|| invalid("ADI daemon returned no reply"))
        })
    }
    fn invoke(&self, inner: &mut Inner, function: u64, args: &[u64]) -> Result<u64, ClientError> {
        let services = inner
            .services
            .clone()
            .ok_or_else(|| invalid("ADI services unavailable"))?;
        {
            let mut s = services.lock().map_err(|_| invalid("ADI state poisoned"))?;
            s.modern.xpc_data.clear();
            s.modern.xpc_sync_reply = None;
        }
        let first = inner.invoke(function, args);
        let request = services
            .lock()
            .map_err(|_| invalid("ADI state poisoned"))?
            .modern
            .xpc_data
            .clone();
        if request.is_empty() {
            first?;
            return Err(invalid("ADI client created no daemon request"));
        }
        let reply = self.exchange_xpc(&request)?;
        services
            .lock()
            .map_err(|_| invalid("ADI state poisoned"))?
            .modern
            .xpc_sync_reply = Some(reply);
        inner.invoke(function, args)
    }
    pub fn start_provisioning(
        &self,
        dsid: u64,
        spim: &[u8],
    ) -> Result<(Vec<u8>, u32), ClientError> {
        if spim.is_empty() || spim.len() > MAX_DATA {
            return Err(invalid("invalid ADI provisioning input"));
        }
        let mut i = self.runtime.lock()?;
        i.begin_call();
        let input = i.scratch(Some(spim), spim.len() as u64)?;
        let pointer = i.scratch(None, 8)?;
        let length = i.scratch(None, 4)?;
        let session = i.scratch(None, 4)?;
        status(
            self.invoke(
                &mut i,
                COMMERCE + 0x1b4400,
                &[dsid, input, spim.len() as u64, pointer, length, session],
            )?,
            "start ADI provisioning",
        )?;
        Ok((
            output(&i, pointer, length)?,
            shims::read_u32(&i.engine.guest(), session)?,
        ))
    }
    pub fn end_provisioning(
        &self,
        session: u32,
        setting: &[u8],
        key: &[u8],
    ) -> Result<(), ClientError> {
        if setting.is_empty() || key.is_empty() || setting.len() > MAX_DATA || key.len() > MAX_DATA
        {
            return Err(invalid("invalid ADI provisioning result"));
        }
        let mut i = self.runtime.lock()?;
        i.begin_call();
        let a = i.scratch(Some(setting), setting.len() as u64)?;
        let b = i.scratch(Some(key), key.len() as u64)?;
        status(
            self.invoke(
                &mut i,
                COMMERCE + 0x1d5124,
                &[session as u64, a, setting.len() as u64, b, key.len() as u64],
            )?,
            "finish ADI provisioning",
        )
    }
    pub fn request_otp(&self, dsid: u64) -> Result<(Vec<u8>, Vec<u8>), ClientError> {
        let mut i = self.runtime.lock()?;
        i.begin_call();
        let a = i.scratch(None, 8)?;
        let b = i.scratch(None, 4)?;
        let c = i.scratch(None, 8)?;
        let d = i.scratch(None, 4)?;
        status(
            self.invoke(&mut i, COMMERCE + 0x1dab04, &[dsid, a, b, c, d])?,
            "request ADI OTP",
        )?;
        Ok((output(&i, a, b)?, output(&i, c, d)?))
    }
    pub fn state(&self) -> Result<Vec<u8>, ClientError> {
        self.daemon.services(|s| {
            s.files
                .get(STATE_PATH)
                .filter(|v| !v.is_empty() && v.len() <= MAX_DATA)
                .cloned()
                .ok_or_else(|| invalid("ADI provisioning created no state"))
        })
    }
    pub fn import_keybag(&mut self, hardware: &[u8], keybag: &[u8]) -> Result<(), ClientError> {
        if keybag.is_empty() || keybag.len() > MAX_DATA {
            return Err(invalid("invalid FairPlay keybag"));
        }
        let hardware = super::hardware_block(hardware)?;
        let mut i = self.runtime.lock()?;
        i.begin_call();
        let hw = i.scratch(Some(&hardware), hardware.len() as u64)?;
        let path = b"/Users/Shared/SC Info\0";
        let path = i.scratch(Some(path), path.len() as u64)?;
        let global = i.scratch(None, 4)?;
        status(
            i.invoke(COMMERCE + 0x1312fc, &[0, hw, path, global])?,
            "initialize FairPlay keybag context",
        )?;
        self.store_global = shims::read_u32(&i.engine.guest(), global)?;
        if self.store_global == 0 {
            return Err(invalid("FairPlay keybag context is null"));
        }
        let input = i.scratch(Some(keybag), keybag.len() as u64)?;
        status(
            i.invoke(
                COMMERCE + 0x16e0f8,
                &[self.store_global as u64, input, keybag.len() as u64],
            )?,
            "import FairPlay keybag",
        )
    }
}
fn output(i: &Inner, pointer: u64, length: u64) -> Result<Vec<u8>, ClientError> {
    let g = i.engine.guest();
    let p = shims::read_u64(&g, pointer)?;
    let n = shims::read_u32(&g, length)? as usize;
    if p == 0 || n == 0 || n > MAX_DATA {
        return Err(invalid("invalid ADI output"));
    }
    g.mem_read(p, n)
}
impl Drop for ModernAdi {
    fn drop(&mut self) {
        if self.store_global != 0
            && let Ok(mut inner) = self.runtime.lock()
        {
            let _ = inner.invoke(COMMERCE + 0x130eb4, &[self.store_global as u64]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires pinned ADI assets in /tmp; synthetic identity, no network or account"]
    async fn cached_modern_adi_initializes() {
        let dir = std::path::Path::new("/tmp/ipatool-adi-assets");
        let bundle = crate::sap::assets::macos27::AdiBundle {
            base: crate::sap::assets::macos27::load_verified(dir).unwrap(),
            adid: std::fs::read(dir.join("adid")).unwrap(),
            fairplayd: std::fs::read(dir.join("fairplayd")).unwrap(),
            kext: std::fs::read(dir.join("FairPlayIOKit")).unwrap(),
        };
        let adi = ModernAdi::open(&AppleClient::for_tests(), &bundle, &[1; 16], &[])
            .await
            .unwrap();
        assert!(adi.state().is_err());
        let adi = Arc::new(adi);
        let mut framework = crate::store::runtime::Runtime::open(
            &AppleClient::for_tests(),
            &bundle.base.apple_media_services,
        )
        .await
        .unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = calls.clone();
        let bridge = adi.clone();
        let result = framework.store_amd_headers(
            "https://auth.itunes.apple.com/auth/v1/native/fast",
            &[0, 1, 2, 3, 4, 5],
            Arc::new(move |service, request| {
                assert_eq!(service, "com.apple.adid");
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                bridge.exchange_xpc(request)
            }),
        );
        assert!(calls.load(std::sync::atomic::Ordering::SeqCst) > 0);
        let error = result.expect_err("synthetic identity must not have a provisioned proof");
        assert!(!error.to_string().contains("unsupported import"), "{error}");
    }
}
