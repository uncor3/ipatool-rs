//! Virtual Darwin services for the macOS 27 ADI/FairPlay guests (Go upstream MIT).
use super::*;
use sha2::{Digest, Sha256};
use std::sync::Arc;
const STATE_PATH: &str = "/var/db/fpsd/adi/adi.pb";
const XPC_TYPE: u64 = 0xffff100000000001;
type FairPlayReply = (Vec<u8>, Vec<u8>, i32);
pub type FairPlayHandler =
    Arc<dyn Fn(&[u8], &[u8], usize) -> Result<FairPlayReply, ClientError> + Send + Sync>;
pub type MachHandler = Arc<dyn Fn(&[u8], usize) -> Result<Vec<u8>, ClientError> + Send + Sync>;
#[derive(Default)]
pub struct Services {
    pub host_uuid: [u8; 16],
    pub paused: bool,
    pub pause_run_loop: bool,
    pub files: HashMap<String, Vec<u8>>,
    path: String,
    offset: usize,
    objects: HashMap<u64, (Option<Vec<u8>>, u64)>,
    next: u64,
    pub xpc_data: Vec<u8>,
    pub xpc_reply: Option<Vec<u8>>,
    pub xpc_sync_reply: Option<Vec<u8>>,
    pub xpc_event: u64,
    pub mach_callback: u64,
    pub mach_info: u64,
    pub mach_reply: Vec<u8>,
    pub fairplay: Option<FairPlayHandler>,
    pub mach_rpc: Option<MachHandler>,
    aes_service: u64,
    buffer_vtable: u64,
}
fn invalid(s: &str) -> ClientError {
    ClientError::Sap(s.into())
}
impl Services {
    pub fn object(&mut self, data: Option<Vec<u8>>) -> Result<u64, ClientError> {
        if self.objects.len() >= 4096 || data.as_ref().is_some_and(|d| d.len() > 1 << 20) {
            return Err(invalid("XPC object limit exceeded"));
        }
        self.next += 1;
        let address = 0xffff000000000000 + self.next;
        self.objects.insert(address, (data, 0));
        Ok(address)
    }
}
pub fn register(shims: &mut Shims, guest: &Guest<'_>) -> Result<(), ClientError> {
    let services: &[(&[&str], Shim)] = &[
        (&["_IOMalloc", "_IOMallocData"], Shim::Malloc),
        (&["_IOMallocAligned"], Shim::Modern("mallocAligned")),
        (&["_IOMallocTypeImpl"], Shim::Modern("mallocTyped")),
        (
            &["_IOMallocTypeVarImpl", "_OSObject_typed_operator_new"],
            Shim::Modern("mallocVariable"),
        ),
        (
            &["_IOLockAlloc", "_IORWLockAlloc"],
            Shim::Modern("mallocLock"),
        ),
        (
            &[
                "_IOFree",
                "_IOFreeAligned",
                "_IOFreeData",
                "_IOLockFree",
                "_IORWLockFree",
                "_OSObject_typed_operator_delete",
            ],
            Shim::Free,
        ),
        (
            &["_IOFreeTypeImpl", "_IOFreeTypeVarImpl"],
            Shim::Modern("freeTyped"),
        ),
        (&["_strnlen"], Shim::Modern("strnlen")),
        (
            &[
                "_CFBundleGetMainBundle",
                "_CFDataGetBytePtr",
                "_CFDataGetLength",
                "_CFStringGetLength",
                "_CFStringGetMaximumSizeForEncoding",
                "_CFUUIDCreateString",
                "_IORegistryEntryFromPath",
                "_IORegistryEntrySearchCFProperty",
                "_getenv",
                "_pthread_self",
            ],
            Shim::ReturnZero,
        ),
        (
            &[
                "_CFDictionaryGetValue",
                "_CFFileDescriptorCreate",
                "_CFFileDescriptorCreateRunLoopSource",
                "_CFMachPortCreateRunLoopSource",
                "_CFRunLoopGetCurrent",
                "_CFRunLoopGetMain",
                "_CFURLCreateFromFileSystemRepresentation",
                "_DADiskCopyDescription",
                "_DADiskCreateFromBSDName",
                "_DASessionCreate",
                "_IORegistryEntryCreateCFProperty",
                "_dispatch_get_global_queue",
                "_dispatch_queue_create",
                "_dispatch_queue_create_with_target",
                "_os_transaction_create",
                "_xpc_connection_create",
            ],
            Shim::ReturnFakeHandle,
        ),
        (
            &[
                "_CFRelease",
                "_CFFileDescriptorEnableCallBacks",
                "_CFFileDescriptorInvalidate",
                "_CFFileSecuritySetMode",
                "_CFRunLoopAddSource",
                "_CFURLCopyResourcePropertyForKey",
                "_CFURLSetResourcePropertyForKey",
                "_CSBackupIsItemExcluded",
                "_CSBackupSetItemExcluded",
                "_IOObjectRelease",
                "_IOLockLock",
                "_IOLockUnlock",
                "_IOLockWakeup",
                "_IORWLockRead",
                "_IORWLockWrite",
                "_IORWLockUnlock",
                "_lck_mtx_lock",
                "_lck_mtx_unlock",
                "_lck_rw_lock_exclusive",
                "_lck_rw_unlock_exclusive",
                "_chmod",
                "_close",
                "_close$UNIX2003",
                "_fchmod",
                "_fcntl",
                "_fcntl$UNIX2003",
                "_kevent",
                "_lockf",
                "_mkdir",
                "_pthread_mutex_lock",
                "_pthread_mutex_unlock",
                "_pthread_rwlock_init",
                "_pthread_rwlock_init$UNIX2003",
                "_pthread_rwlock_destroy",
                "_pthread_rwlock_rdlock",
                "_pthread_rwlock_unlock",
                "_pthread_rwlock_unlock$UNIX2003",
                "_pthread_rwlock_wrlock",
                "_pthread_rwlock_wrlock$UNIX2003",
                "_pthread_set_qos_class_self_np",
                "_CFRunLoopStop",
                "_getpid",
                "_getuid",
                "_notify_post",
                "_ptrace",
                "_sched_yield",
                "_signal",
                "_umask",
                "_os_release",
                "_xpc_connection_activate",
                "_xpc_connection_cancel",
                "_xpc_connection_resume",
                "_xpc_connection_set_target_queue",
                "_xpc_dictionary_set_bool",
                "_xpc_dictionary_set_int64",
                "_xpc_dictionary_set_string",
                "_xpc_dictionary_set_uint64",
                "_xpc_dictionary_set_value",
                "_xpc_release",
                "_xpc_retain",
                "_xpc_transaction_begin",
                "_xpc_transaction_end",
            ],
            Shim::ReturnZero,
        ),
        (&["_IOLog", "_IOLogv"], Shim::ReturnZero),
        (
            &["_notify_register_check"],
            Shim::Modern("notifyRegisterCheck"),
        ),
        (&["_notify_check"], Shim::Modern("notifyCheck")),
        (&["_notify_get_state"], Shim::Modern("notifyGetState")),
        (&["_notify_cancel"], Shim::ReturnZero),
        (&["_atexit"], Shim::ReturnZero),
        (&["_CFRunLoopRun"], Shim::Modern("cfRunLoopRun")),
        (
            &["_CFMachPortCreateWithPort"],
            Shim::Modern("cfMachPortCreateWithPort"),
        ),
        (&["_CFMachPortGetPort"], Shim::Modern("returnOne")),
        (
            &[
                "_SecTaskCreateWithAuditToken",
                "_SecTaskCopyValueForEntitlement",
            ],
            Shim::ReturnFakeHandle,
        ),
        (&["_CFStringCreateWithCString"], Shim::CfStringCreate),
        (
            &["_CFStringCreateWithCStringNoCopy"],
            Shim::Modern("cfStringCreateNoCopy"),
        ),
        (&["_CFStringGetCString"], Shim::Modern("cfStringGetCString")),
        (
            &["_CFGetTypeID", "_CFNumberGetTypeID"],
            Shim::Modern("returnOne"),
        ),
        (&["_CFStringGetTypeID"], Shim::Modern("returnTwo")),
        (&["_CFDictionaryGetTypeID"], Shim::Modern("returnThree")),
        (&["_CFNumberGetValue"], Shim::Modern("cfNumberGetValue")),
        (
            &["___chkstk_darwin", "____chkstk_darwin"],
            Shim::ReturnUnchanged,
        ),
        (
            &["__ZN9IOService15serviceMatchingEPKcP12OSDictionary"],
            Shim::ReturnUnchanged,
        ),
        (
            &["__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec"],
            Shim::Modern("waitForKernelService"),
        ),
        (
            &["__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm"],
            Shim::Modern("newKernelBufferDescriptor"),
        ),
        (
            &["__ZN18IOMemoryDescriptor16withAddressRangeEyyjP4task"],
            Shim::Modern("newKernelBufferDescriptorAt"),
        ),
        (&["_IOIteratorNext"], Shim::IoIteratorNext),
        (
            &["_IOConnectCallStructMethod"],
            Shim::Modern("ioConnectCallStructMethod"),
        ),
        (
            &["_IORegistryEntryGetParentEntry"],
            Shim::IoRegistryEntryGetParentEntry,
        ),
        (
            &["_IOServiceGetMatchingServices"],
            Shim::IoServiceGetMatchingServices,
        ),
        (&["_IOServiceGetMatchingService"], Shim::Modern("returnOne")),
        (&["_IOServiceMatching"], Shim::ReturnFakeHandle),
        (&["_IOMainPort"], Shim::Modern("ioMainPort")),
        (&["_IOServiceOpen"], Shim::Modern("ioServiceOpen")),
        (
            &["_OSAtomicCompareAndSwap32Barrier"],
            Shim::CompareAndSwap32,
        ),
        (&["___error"], Shim::ErrorPointer),
        (
            &["_abort", "___stack_chk_fail", "dyld_stub_binder"],
            Shim::Abort,
        ),
        (&["_arc4random"], Shim::Arc4Random),
        (&["_random"], Shim::Modern("random31")),
        (&["_arc4random_uniform"], Shim::Modern("arc4randomUniform")),
        (
            &["_read_random", "_kernel_read_random"],
            Shim::Modern("readRandom"),
        ),
        (&["_audit_token_to_au32"], Shim::Modern("auditTokenToAU32")),
        (&["_audit_token_to_euid"], Shim::ReturnZero),
        (&["_basename"], Shim::Basename),
        (&["_bootstrap_look_up"], Shim::BootstrapLookup),
        (&["_bootstrap_check_in"], Shim::Modern("bootstrapCheckIn")),
        (
            &["_mach_msg_rpc_from_kernel_proper"],
            Shim::Modern("machMsgRPCFromKernel"),
        ),
        (
            &["_mach_msg", "_mach_msg2_internal"],
            Shim::Modern("machMsg"),
        ),
        (
            &[
                "_mach_msg_destroy",
                "_mach_msg_destroy_from_kernel_proper",
                "_mach_port_deallocate",
                "_mig_dealloc_reply_port",
                "_mig_deallocate",
                "_mig_put_reply_port",
            ],
            Shim::ReturnZero,
        ),
        (&["_mig_get_reply_port"], Shim::Modern("returnOne")),
        (&["_dispatch_once"], Shim::DispatchOnce),
        (&["_dlopen"], Shim::Dlopen),
        (&["_dlsym"], Shim::Dlsym),
        (&["_statfs", "_statfs$INODE64"], Shim::ReturnMinusOne),
        (&["_fstat"], Shim::Modern("fstat")),
        (&["_ftruncate"], Shim::Modern("ftruncate")),
        (&["_gettimeofday"], Shim::Gettimeofday),
        (
            &["_clock_get_calendar_microtime"],
            Shim::Modern("clockGetCalendarMicrotime"),
        ),
        (&["_time"], Shim::Modern("currentTime")),
        (&["_gethostuuid"], Shim::Modern("gethostuuid")),
        (&["_objc_msgSend"], Shim::ObjcMsgSend),
        (&["_open", "_open$UNIX2003"], Shim::Modern("open")),
        (
            &["_lstat", "_lstat$INODE64", "_stat", "_stat$INODE64"],
            Shim::Modern("lstat"),
        ),
        (&["_pthread_once"], Shim::PthreadOnce),
        (&["_proc_pidpath"], Shim::Modern("procPIDPath")),
        (&["_read", "_read$UNIX2003"], Shim::Modern("read")),
        (&["_write"], Shim::Modern("write")),
        (&["_unlink"], Shim::Modern("unlink")),
        (&["_sysctl"], Shim::ReturnMinusOne),
        (&["_sysctlbyname"], Shim::Sysctlbyname),
        (&["_sysconf"], Shim::Sysconf),
        (
            &["_xpc_dictionary_get_data"],
            Shim::Modern("xpcDictionaryGetData"),
        ),
        (
            &["_xpc_dictionary_set_data"],
            Shim::Modern("xpcDictionarySetData"),
        ),
        (
            &["_xpc_connection_create_mach_service"],
            Shim::Modern("xpcConnectionCreateMachService"),
        ),
        (
            &["_xpc_connection_send_message_with_reply_sync"],
            Shim::Modern("xpcConnectionSendMessageWithReplySync"),
        ),
        (
            &["_xpc_connection_set_event_handler"],
            Shim::Modern("xpcConnectionSetEventHandler"),
        ),
        (
            &["_xpc_dictionary_create_empty"],
            Shim::Modern("xpcDictionaryCreateEmpty"),
        ),
        (
            &["_xpc_dictionary_create_reply"],
            Shim::Modern("xpcDictionaryCreateReply"),
        ),
        (
            &["_xpc_dictionary_get_audit_token"],
            Shim::Modern("xpcDictionaryGetAuditToken"),
        ),
        (
            &["_xpc_dictionary_send_reply"],
            Shim::Modern("xpcDictionarySendReply"),
        ),
        (&["_xpc_get_type"], Shim::Modern("xpcGetType")),
        (&["_kqueue"], Shim::Modern("kqueue")),
        (&["_os_log_type_enabled"], Shim::Modern("returnOne")),
        (&["_os_log_impl", "__os_log_impl"], Shim::ReturnZero),
    ];
    for (names, handler) in services {
        for name in *names {
            let address = shims.add_function(name, handler.clone(), guest)?;
            shims.entries.insert(address, handler.clone());
        }
    }
    for name in [
        "_NDR_record",
        "_kCFAllocatorDefault",
        "_kCFAllocatorNull",
        "_kDADiskDescriptionVolumeUUIDKey",
        "_kIOMasterPortDefault",
    ] {
        shims.add_data(name, &[0; 8], guest)?;
    }
    for (name, value) in [
        ("_kCFBooleanFalse", u64::MAX),
        ("_kCFBooleanTrue", u64::MAX),
        ("__xpc_type_dictionary", XPC_TYPE),
        ("__xpc_type_error", XPC_TYPE + 1),
        ("__xpc_error_connection_invalid", XPC_TYPE + 2),
    ] {
        shims.add_data(name, &value.to_le_bytes(), guest)?;
    }
    Ok(())
}

pub fn handle(s: &mut Shims, g: &Guest<'_>, handler: &str) -> Result<(), ClientError> {
    let a = |i| argument(g, i);
    let value = match handler {
        "mallocTyped" => {
            let size = read_u32(g, a(0)? + 44)? & 0x00ff_ffff;
            memory::allocate(s, size as u64)?
        }
        "mallocVariable" => memory::allocate(s, a(1)?)?,
        "mallocAligned" => memory::allocate_aligned(s, a(0)?, a(1)?)?,
        "mallocLock" => {
            let p = memory::allocate(s, 8)?;
            g.mem_write(p, &[0; 8])?;
            p
        }
        "freeTyped" => {
            let p = a(1)?;
            if p != 0 {
                memory::release(s, g, p)?;
            }
            0
        }
        "strnlen" => {
            let maximum = checked_size(a(1)?)?;
            let bytes = g.mem_read(a(0)?, maximum)?;
            bytes.iter().position(|b| *b == 0).unwrap_or(maximum) as u64
        }
        "returnOne" => 1,
        "returnTwo" => 2,
        "returnThree" => 3,
        "kqueue" => 6,
        "cfRunLoopRun" => {
            if s.modern.pause_run_loop {
                s.modern.paused = true;
                g.stop()?;
            }
            0
        }
        "cfStringCreateNoCopy" => a(1)?,
        "cfNumberGetValue" => {
            let p = a(2)?;
            if p != 0 {
                write_u32(g, p, 3184554750)?;
            }
            1
        }
        "cfStringGetCString" => {
            let (p, out, cap) = (a(0)?, a(1)?, a(2)?);
            if out == 0 || cap == 0 {
                0
            } else {
                let text = if p == 0 || p == u64::MAX {
                    String::new()
                } else {
                    read_c_string(g, p).unwrap_or_default()
                };
                let mut bytes = text.into_bytes();
                bytes.push(0);
                if bytes.len() as u64 > cap {
                    0
                } else {
                    g.mem_write(out, &bytes)?;
                    1
                }
            }
        }
        "gethostuuid" => {
            if s.modern.host_uuid == [0; 16] {
                return Err(invalid("guest host UUID is unavailable"));
            }
            let p = a(0)?;
            if p != 0 {
                g.mem_write(p, &s.modern.host_uuid)?;
            }
            0
        }
        "currentTime" => {
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| invalid("guest clock unavailable"))?
                .as_secs();
            let p = a(0)?;
            if p != 0 {
                write_u64(g, p, n)?;
            }
            n
        }
        "clockGetCalendarMicrotime" => {
            let n = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| invalid("guest clock unavailable"))?;
            write_u32(g, a(0)?, n.as_secs() as u32)?;
            write_u32(g, a(1)?, n.subsec_micros())?;
            0
        }
        "notifyRegisterCheck" | "notifyCheck" | "notifyGetState" => {
            let p = a(1)?;
            if p != 0 {
                if handler == "notifyGetState" {
                    write_u64(g, p, 0)?;
                } else {
                    write_u32(g, p, u32::from(handler == "notifyRegisterCheck"))?;
                }
            }
            0
        }
        "ioMainPort" | "bootstrapCheckIn" | "ioServiceOpen" => {
            let index = match handler {
                "ioMainPort" => 1,
                "bootstrapCheckIn" => 2,
                _ => 3,
            };
            let p = a(index)?;
            if p != 0 {
                write_u32(g, p, if handler == "ioServiceOpen" { 7 } else { 1 })?;
            }
            0
        }
        "cfMachPortCreateWithPort" => {
            s.modern.mach_callback = a(2)?;
            let context = a(3)?;
            s.modern.mach_info = if context == 0 {
                0
            } else {
                read_u64(g, context + 8)?
            };
            let release = a(4)?;
            if release != 0 {
                g.mem_write(release, &[0])?;
            }
            u64::MAX
        }
        "auditTokenToAU32" => {
            for (index, value) in [0, 0, 0, 0, 0, 123, 100000, 1].into_iter().enumerate() {
                let p = a(index + 1)?;
                if p != 0 {
                    write_u32(g, p, value)?;
                }
            }
            0
        }
        "readRandom" => {
            let n = checked_size(a(1)?)?;
            let mut bytes = vec![0; n];
            getrandom::fill(&mut bytes).map_err(|_| invalid("guest entropy unavailable"))?;
            g.mem_write(a(0)?, &bytes)?;
            0
        }
        "random31" => {
            let mut bytes = [0; 4];
            getrandom::fill(&mut bytes).map_err(|_| invalid("guest entropy unavailable"))?;
            (u32::from_le_bytes(bytes) & 0x7fffffff) as u64
        }
        "arc4randomUniform" => {
            let upper = a(0)?;
            if upper < 2 {
                0
            } else {
                if upper > u32::MAX as u64 {
                    return Err(invalid("invalid random bound"));
                }
                let limit = (u32::MAX as u64 + 1) / upper * upper;
                loop {
                    let mut bytes = [0; 4];
                    getrandom::fill(&mut bytes)
                        .map_err(|_| invalid("guest entropy unavailable"))?;
                    let value = u32::from_le_bytes(bytes) as u64;
                    if value < limit {
                        break value % upper;
                    }
                }
            }
        }
        "xpcConnectionCreateMachService"
        | "xpcDictionaryCreateEmpty"
        | "xpcDictionaryCreateReply" => s.modern.object(None)?,
        "xpcConnectionSendMessageWithReplySync" => {
            let data = s.modern.xpc_sync_reply.clone();
            s.modern.object(data)?
        }
        "xpcConnectionSetEventHandler" => {
            let block = a(1)?;
            let copied = memory::allocate(s, 64)?;
            g.mem_write(copied, &g.mem_read(block, 64)?)?;
            s.modern.xpc_event = copied;
            0
        }
        "xpcGetType" => {
            if s.modern.objects.contains_key(&a(0)?) {
                *s.symbols
                    .get("__xpc_type_dictionary")
                    .ok_or_else(|| invalid("missing XPC type"))?
            } else {
                0
            }
        }
        "xpcDictionaryGetAuditToken" => {
            let p = a(1)?;
            if p != 0 {
                let mut token = [0; 32];
                token[..4].copy_from_slice(&u32::MAX.to_le_bytes());
                token[20..24].copy_from_slice(&123u32.to_le_bytes());
                token[24..28].copy_from_slice(&100000u32.to_le_bytes());
                token[28..32].copy_from_slice(&1u32.to_le_bytes());
                g.mem_write(p, &token)?;
            }
            0
        }
        "xpcDictionarySetData" => {
            let length = a(3)?;
            if length > 1 << 20 {
                return Err(invalid("XPC payload exceeds limit"));
            }
            let data = g.mem_read(a(2)?, length as usize)?;
            s.modern.xpc_data = data.clone();
            if let Some(object) = s.modern.objects.get_mut(&a(0)?) {
                object.0 = Some(data);
                object.1 = 0;
            }
            0
        }
        "xpcDictionaryGetData" => {
            let object = a(0)?;
            let output = a(2)?;
            if let Some((Some(data), mut pointer)) = s.modern.objects.get(&object).cloned() {
                if pointer == 0 {
                    pointer = memory::allocate(s, data.len().max(1) as u64)?;
                    if !data.is_empty() {
                        g.mem_write(pointer, &data)?;
                    }
                    s.modern.objects.get_mut(&object).unwrap().1 = pointer;
                }
                if output != 0 {
                    write_u64(g, output, data.len() as u64)?;
                }
                pointer
            } else {
                if output != 0 {
                    write_u64(g, output, 0)?;
                }
                0
            }
        }
        "xpcDictionarySendReply" => {
            let data = s
                .modern
                .objects
                .get(&a(0)?)
                .and_then(|o| o.0.clone())
                .unwrap_or_default();
            s.modern.xpc_reply = Some(data);
            0
        }
        "machMsg" => {
            let size = a(2)?;
            if size != 0 {
                if size > 1 << 20 {
                    return Err(invalid("Mach payload exceeds limit"));
                }
                s.modern.mach_reply = g.mem_read(a(0)?, size as usize)?;
            }
            0
        }
        "machMsgRPCFromKernel" => {
            let (p, size, capacity) = (a(0)?, a(1)?, a(2)?);
            if size == 0 || size > 1 << 20 || capacity > 1 << 20 {
                return Err(invalid("invalid kernel Mach RPC size"));
            }
            let request = g.mem_read(p, size as usize)?;
            let handler = s
                .modern
                .mach_rpc
                .as_ref()
                .ok_or_else(|| invalid("kernel Mach RPC handler unavailable"))?
                .clone();
            let reply = handler(&request, capacity as usize)?;
            if reply.is_empty() || reply.len() as u64 > capacity {
                return Err(invalid("invalid kernel Mach RPC reply"));
            }
            g.mem_write(p, &reply)?;
            0
        }
        "open" => {
            let path = read_c_string(g, a(0)?)?;
            if path == "/var/db" || path == "/var/setup" {
                4
            } else if path == STATE_PATH {
                if !s.modern.files.contains_key(&path) && a(1)? & 0x200 == 0 {
                    u64::MAX
                } else {
                    s.modern.files.entry(path.clone()).or_default();
                    s.modern.path = path;
                    s.modern.offset = 0;
                    5
                }
            } else if path == "./../CoreFP.icxs" {
                s.icxs_offset = 0;
                3
            } else {
                u64::MAX
            }
        }
        "lstat" => {
            let path = read_c_string(g, a(0)?)?;
            let file = s.modern.files.contains_key(&path);
            if ["/var/db/fpsd/adi", "/var/db", "/var/setup"].contains(&path.as_str())
                || (path == STATE_PATH && file)
            {
                g.mem_write(a(1)? + 4, if file { &[0x80, 0x81] } else { &[0xed, 0x41] })?;
                0
            } else {
                u64::MAX
            }
        }
        "fstat" => {
            if a(0)? != 5 {
                u64::MAX
            } else {
                let p = a(1)?;
                g.mem_write(p, &[0; 144])?;
                g.mem_write(p + 4, &[0x80, 0x81])?;
                write_u64(
                    g,
                    p + 96,
                    s.modern.files.get(&s.modern.path).map_or(0, Vec::len) as u64,
                )?;
                0
            }
        }
        "ftruncate" => {
            let n = a(1)?;
            if a(0)? != 5 || n > 1 << 20 {
                u64::MAX
            } else {
                s.modern
                    .files
                    .entry(s.modern.path.clone())
                    .or_default()
                    .resize(n as usize, 0);
                s.modern.offset = s.modern.offset.min(n as usize);
                0
            }
        }
        "read" => {
            let (fd, p, n) = (a(0)?, a(1)?, checked_size(a(2)?)?);
            match fd {
                3 => {
                    let n = n.min(s.icxs.len().saturating_sub(s.icxs_offset));
                    g.mem_write(p, &s.icxs[s.icxs_offset..s.icxs_offset + n])?;
                    s.icxs_offset += n;
                    n as u64
                }
                5 => {
                    let data = s
                        .modern
                        .files
                        .get(&s.modern.path)
                        .ok_or_else(|| invalid("virtual ADI file not open"))?;
                    let n = n.min(data.len().saturating_sub(s.modern.offset));
                    g.mem_write(p, &data[s.modern.offset..s.modern.offset + n])?;
                    s.modern.offset += n;
                    n as u64
                }
                _ => u64::MAX,
            }
        }
        "write" => {
            let (fd, p, n) = (a(0)?, a(1)?, a(2)?);
            let end = s
                .modern
                .offset
                .checked_add(n as usize)
                .filter(|n| *n <= 1 << 20);
            if let Some(end) = end.filter(|_| fd == 5) {
                let data = g.mem_read(p, n as usize)?;
                let state = s.modern.files.entry(s.modern.path.clone()).or_default();
                if end > state.len() {
                    state.resize(end, 0);
                }
                state[s.modern.offset..end].copy_from_slice(&data);
                s.modern.offset = end;
                n
            } else {
                u64::MAX
            }
        }
        "unlink" => {
            let path = read_c_string(g, a(0)?)?;
            if path == STATE_PATH {
                s.modern.files.remove(&path);
                s.modern.offset = 0;
                0
            } else {
                u64::MAX
            }
        }
        "procPIDPath" => {
            let path=b"/System/Library/PrivateFrameworks/CommerceKit.framework/Versions/A/Resources/commerce\0";
            if a(1)? == 0 || a(2)? < path.len() as u64 {
                u64::MAX
            } else {
                g.mem_write(a(1)?, path)?;
                path.len() as u64 - 1
            }
        }
        "ioConnectCallStructMethod" => {
            let (selector, p, n, out, cap_pointer) = (a(1)?, a(2)?, a(3)?, a(4)?, a(5)?);
            let capacity = if cap_pointer == 0 {
                0
            } else {
                read_u64(g, cap_pointer)?
            };
            if n > 1 << 20 || capacity > 1 << 20 {
                return Err(invalid("FairPlay IOKit buffer exceeds limit"));
            }
            let input = g.mem_read(p, n as usize)?;
            let (indirect_address, indirect) = if selector == 26 && input.len() == 16 {
                let p = u64::from_le_bytes(input[..8].try_into().unwrap());
                let n = u64::from_le_bytes(input[8..].try_into().unwrap());
                if n == 0 || n > 1 << 20 {
                    return Err(invalid("invalid FairPlay indirect size"));
                }
                (p, g.mem_read(p, n as usize)?)
            } else {
                (0, Vec::new())
            };
            let handler = s
                .modern
                .fairplay
                .as_ref()
                .ok_or_else(|| invalid("FairPlay IOKit handler unavailable"))?
                .clone();
            let (mut output, mut indirect_output, mut code) =
                handler(&input, &indirect, capacity as usize)?;
            // Match upstream's specific selector-26 checksum recovery after a
            // FairPlay error. Other selectors/errors remain failures.
            if code != 0
                && selector == 26
                && indirect.len() >= 16
                && input.len() == capacity as usize
            {
                indirect_output = indirect.clone();
                let n = indirect_output.len() - 16;
                let hash = Sha256::digest(&indirect_output[..n]);
                indirect_output[n..].copy_from_slice(&hash[..16]);
                output = input;
                code = 0;
            }
            if output.len() as u64 > capacity || indirect_output.len() > indirect.len() {
                return Err(invalid("FairPlay output exceeds caller buffer"));
            }
            if !indirect_output.is_empty() {
                g.mem_write(indirect_address, &indirect_output)?;
                if output.len() >= 8 {
                    output[..8].copy_from_slice(&indirect_address.to_le_bytes());
                }
            }
            if !output.is_empty() {
                g.mem_write(out, &output)?;
            }
            if cap_pointer != 0 {
                write_u64(g, cap_pointer, output.len() as u64)?;
            }
            code as u32 as u64
        }
        "waitForKernelService" => {
            if read_c_string(g, a(0)?)? != "IOAESAccelerator" {
                0
            } else if s.modern.aes_service != 0 {
                s.modern.aes_service
            } else {
                let empty = s.add_function("kernel.ioaes.unhandled", Shim::ReturnZero, g)?;
                let retain = s.add_function("kernel.ioaes.retain", Shim::ReturnUnchanged, g)?;
                let perform =
                    s.add_function("kernel.ioaes.perform", Shim::Modern("ioAESPerform"), g)?;
                let mut bytes = vec![0; 0x900];
                for chunk in bytes.chunks_exact_mut(8) {
                    chunk.copy_from_slice(&empty.to_le_bytes());
                }
                for (offset, pointer) in [(0x20, retain), (0x550, perform), (0x890, perform)] {
                    bytes[offset..offset + 8].copy_from_slice(&pointer.to_le_bytes());
                }
                let table = s.add_data("kernel.ioaes.vtable", &bytes, g)?;
                let service = memory::allocate(s, 16)?;
                write_u64(g, service, table)?;
                s.modern.aes_service = service;
                service
            }
        }
        "newKernelBufferDescriptor" | "newKernelBufferDescriptorAt" => {
            let (buffer, capacity) = if handler == "newKernelBufferDescriptor" {
                let capacity = a(2)?;
                if capacity == 0 || capacity > MAX_TRANSFER {
                    return set_result(g, 0);
                }
                let p = memory::allocate(s, capacity)?;
                g.mem_write(p, &vec![0; capacity as usize])?;
                (p, capacity)
            } else {
                (a(0)?, a(1)?)
            };
            if buffer == 0 || capacity == 0 || capacity > MAX_TRANSFER {
                0
            } else {
                kernel_buffer(s, g, buffer, capacity)?
            }
        }
        "kernelBufferPrepare" => {
            let (buffer, capacity) = (read_u64(g, a(0)? + 8)?, read_u64(g, a(0)? + 16)?);
            if buffer == 0 || capacity == 0 || capacity > MAX_TRANSFER {
                3
            } else {
                0
            }
        }
        "kernelBufferAddress" => read_u64(g, a(0)? + 8)?,
        "kernelBufferRead" | "kernelBufferWrite" => {
            let (descriptor, offset, p, n) = (a(0)?, a(1)?, a(2)?, a(3)?);
            let (buffer, capacity) = (read_u64(g, descriptor + 8)?, read_u64(g, descriptor + 16)?);
            if offset > capacity || n > capacity - offset || n > MAX_TRANSFER {
                0
            } else {
                let (source, dest) = if handler == "kernelBufferWrite" {
                    (p, buffer + offset)
                } else {
                    (buffer + offset, p)
                };
                g.mem_write(dest, &g.mem_read(source, n as usize)?)?;
                n
            }
        }
        "ioAESPerform" => {
            let (source, destination, n, iv, operation, key, offset, out_offset) =
                (a(1)?, a(2)?, a(3)?, a(4)?, a(5)?, a(6)?, a(7)?, a(8)?);
            let (source_capacity, dest_capacity) =
                (read_u64(g, source + 16)?, read_u64(g, destination + 16)?);
            if n == 0
                || n > MAX_TRANSFER
                || n % 16 != 0
                || offset > source_capacity
                || n > source_capacity - offset
                || out_offset > dest_capacity
                || n > dest_capacity - out_offset
            {
                3
            } else {
                let source = read_u64(g, source + 8)? + offset;
                let destination = read_u64(g, destination + 8)? + out_offset;
                let (output, new_iv) = ioaes(
                    &g.mem_read(source, n as usize)?,
                    &g.mem_read(iv, 16)?,
                    operation as u32,
                    &g.mem_read(key, 40)?,
                )?;
                g.mem_write(destination, &output)?;
                g.mem_write(iv, &new_iv)?;
                0
            }
        }
        _ => {
            return Err(invalid(&format!(
                "unimplemented modern guest service {handler}"
            )));
        }
    };
    set_result(g, value)
}
fn kernel_buffer(
    s: &mut Shims,
    g: &Guest<'_>,
    buffer: u64,
    capacity: u64,
) -> Result<u64, ClientError> {
    if s.modern.buffer_vtable == 0 {
        let unsupported = s.add_function(
            "kernel.iobuffer.unsupported",
            Shim::Unsupported("kernel buffer virtual method".into()),
            g,
        )?;
        let mut bytes = vec![0; 0x1000];
        for chunk in bytes.chunks_exact_mut(8) {
            chunk.copy_from_slice(&unsupported.to_le_bytes());
        }
        for (offset, handler) in [
            (0x28, "returnZero"),
            (0xc8, "kernelBufferRead"),
            (0xd0, "kernelBufferWrite"),
            (0xd8, "kernelBufferPrepare"),
            (0xe0, "returnZero"),
            (0x148, "kernelBufferAddress"),
            (0x218, "kernelBufferPrepare"),
            (0x220, "returnZero"),
            (0x308, "kernelBufferAddress"),
        ] {
            let method = if handler == "returnZero" {
                Shim::ReturnZero
            } else {
                Shim::Modern(handler)
            };
            let p = s.add_function(handler, method, g)?;
            bytes[offset..offset + 8].copy_from_slice(&p.to_le_bytes());
        }
        s.modern.buffer_vtable = s.add_data("kernel.iobuffer.vtable", &bytes, g)?;
    }
    let p = memory::allocate(s, 24)?;
    write_u64(g, p, s.modern.buffer_vtable)?;
    write_u64(g, p + 8, buffer)?;
    write_u64(g, p + 16, capacity)?;
    Ok(p)
}
fn ioaes(
    source: &[u8],
    iv: &[u8],
    operation: u32,
    key: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), ClientError> {
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
    if source.is_empty()
        || !source.len().is_multiple_of(16)
        || iv.len() != 16
        || key.len() != 40
        || u32::from_le_bytes(key[36..40].try_into().unwrap()) != 0x89c
    {
        return Err(invalid("invalid IOAES parameters or device-key handle"));
    }
    let cipher = aes::Aes128::new_from_slice(&[0; 16])
        .map_err(|_| invalid("IOAES key initialization failed"))?;
    let mut chain: [u8; 16] = iv.try_into().unwrap();
    let mut output = Vec::with_capacity(source.len());
    for input in source.chunks_exact(16) {
        let mut block = GenericArray::clone_from_slice(input);
        match operation {
            0 => {
                for i in 0..16 {
                    block[i] ^= chain[i];
                }
                cipher.encrypt_block(&mut block);
                chain.copy_from_slice(&block);
            }
            1 => {
                cipher.decrypt_block(&mut block);
                for i in 0..16 {
                    block[i] ^= chain[i];
                }
                chain.copy_from_slice(input);
            }
            _ => return Err(invalid("unsupported IOAES operation")),
        };
        output.extend_from_slice(&block);
    }
    Ok((output, chain))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ioaes_matches_known_aes_cbc_vector_and_updates_iv() {
        let mut key = [0; 40];
        key[36..].copy_from_slice(&0x89cu32.to_le_bytes());
        let input = [0; 32];
        let (encrypted, iv) = ioaes(&input, &[0; 16], 0, &key).unwrap();
        assert_eq!(
            &encrypted[..16],
            &[
                0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
                0x2b, 0x2e
            ]
        );
        assert_eq!(&iv, &encrypted[16..]);
        let (decrypted, iv) = ioaes(&encrypted, &[0; 16], 1, &key).unwrap();
        assert_eq!(decrypted, input);
        assert_eq!(&iv, &encrypted[16..]);
        assert!(ioaes(&[0; 15], &[0; 16], 0, &key).is_err());
        assert!(ioaes(&input, &[0; 16], 2, &key).is_err());
        key[36] = 0;
        assert!(ioaes(&input, &[0; 16], 0, &key).is_err());
    }
    #[test]
    fn opaque_xpc_objects_are_bounded() {
        let mut s = Services::default();
        for _ in 0..4096 {
            s.object(None).unwrap();
        }
        assert!(s.object(None).is_err());
    }
}
