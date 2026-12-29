//! Native Windows Service Control Manager (SCM) dispatcher for `turnbuckle-agent service`.
//! Falls back cleanly to interactive console mode if not launched by SCM (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`).

#[cfg(windows)]
pub mod imp {
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use std::sync::OnceLock;
    use tokio::sync::watch;
    use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    const SERVICE_NAME: &str = "TurnbuckleAgent";

    static STOP_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();
    static RUNNER: OnceLock<Box<dyn Fn(watch::Receiver<bool>) + Send + Sync>> = OnceLock::new();

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn set_state(state: u32, controls_accepted: u32, wait_hint: u32) {
        let Some(&handle) = STATUS_HANDLE.get() else {
            return;
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        SetServiceStatus(handle as SERVICE_STATUS_HANDLE, &status);
    }

    unsafe extern "system" fn ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                set_state(SERVICE_STOP_PENDING, 0, 5_000);
                if let Some(tx) = STOP_TX.get() {
                    let _ = tx.send(true);
                }
                0 // NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name = to_wide(SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(ctrl_handler), null_mut());
        if handle.is_null() {
            return;
        }
        let _ = STATUS_HANDLE.set(handle as usize);
        set_state(SERVICE_START_PENDING, 0, 5_000);

        let (tx, rx) = watch::channel(false);
        let _ = STOP_TX.set(tx);
        set_state(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0);

        if let Some(run_fn) = RUNNER.get() {
            run_fn(rx);
        }

        set_state(SERVICE_STOPPED, 0, 0);
    }

    /// Attempts to run under Windows SCM.
    /// Returns `Ok(true)` if handled by SCM, `Ok(false)` if not launched by SCM (run console mode instead).
    pub fn try_run_as_service<F>(f: F) -> anyhow::Result<bool>
    where
        F: Fn(watch::Receiver<bool>) + Send + Sync + 'static,
    {
        let _ = RUNNER.set(Box::new(f));
        let mut name = to_wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok != 0 {
            return Ok(true);
        }
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            return Ok(false);
        }
        anyhow::bail!("StartServiceCtrlDispatcherW failed with error {err}")
    }
}
