//! Host-agent process and protected local IPC server.

#[cfg(unix)]
mod unix_main {
    use openstream_host_agent::{
        APPROVED_SESSION_PEER_DEADLINE, AgentError, AgentIpcCommand, AgentIpcRequest,
        AgentIpcResponse, HOST_AGENT_PROTOCOL_VERSION, HostAgent, HostAgentCommand,
        HostAgentConfig, HostBackend, HostErrorCode, run_preflight,
    };
    use openstream_local_ipc::{Endpoint, IpcError, read_frame, write_frame};
    use openstream_settings::{
        AppConfig, CaptureMode, apply_environment_overrides, default_config,
    };
    use std::env;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::sync::{Mutex, watch};
    use tokio::task::JoinSet;

    const IPC_READ_TIMEOUT: Duration = Duration::from_secs(30);
    const TICK_INTERVAL: Duration = Duration::from_millis(100);
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

    /// Everything `build_config` resolves from defaults and environment.
    struct AgentStartup {
        config: HostAgentConfig,
        report: openstream_host_agent::PreflightReport,
        /// Whether this agent's own effective startup configuration asks
        /// the machine to host at launch. A persistent service starts from
        /// defaults plus environment overrides; a desktop shell may also
        /// replace the validated child configuration through the typed IPC
        /// settings command.
        host_enabled: bool,
    }

    pub(crate) async fn run() -> Result<(), String> {
        let AgentStartup {
            config,
            report,
            host_enabled,
        } = build_config()?;
        eprintln!(
            "OpenStream host agent: selected backend={}",
            report.selected.label()
        );
        if let Some(reason) = report.reason {
            return Err(format!("host preflight failed: {reason:?}"));
        }

        let socket = socket_path()?;
        let endpoint = Endpoint::new(socket).map_err(|error| error.to_string())?;
        let listener = bind_endpoint(&endpoint).await?;
        let agent = HostAgent::new(config).map_err(|error| error.to_string())?;
        let agent = Arc::new(Mutex::new(agent));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut connections = JoinSet::new();
        let mut ticker = tokio::time::interval(TICK_INTERVAL);
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|error| format!("could not install SIGTERM handler: {error}"))?;

        // Enable hosting at launch only when this agent's effective startup
        // configuration says the machine hosts. Enabling accepts sessions; a
        // child is spawned now only if that configuration already names a
        // session. A freshly opened shell can still reconcile an
        // already-running service, and future settings changes use the typed
        // StartWithSettings path below.
        if host_enabled {
            let mut guard = agent.lock().await;
            let events = guard
                .enable_hosting(Instant::now())
                .map_err(|error| error.to_string())?;
            log_events(&events);
            eprintln!("OpenStream host agent: hosting is enabled; accepting sessions");
        } else {
            eprintln!(
                "OpenStream host agent: hosting is disabled in this agent's startup configuration; waiting for a Start request"
            );
        }

        loop {
            tokio::select! {
                accept = listener.accept() => {
                    match accept {
                        Ok((stream, _address)) => {
                            let child_agent = Arc::clone(&agent);
                            let child_shutdown = shutdown_tx.clone();
                            connections.spawn(async move {
                                if let Err(error) = serve_connection(stream, child_agent, child_shutdown).await {
                                    eprintln!("OpenStream host agent IPC closed: {error}");
                                }
                            });
                        }
                        Err(error) => {
                            eprintln!("OpenStream host agent IPC accept failed: {}", error.kind());
                        }
                    }
                }
                _ = ticker.tick() => {
                    let mut guard = agent.lock().await;
                    match guard.tick(Instant::now()) {
                        Ok(events) => log_events(&events),
                        Err(error) => eprintln!("OpenStream host agent tick failed: {error}"),
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                result = &mut ctrl_c => {
                    if let Err(error) = result {
                        eprintln!("OpenStream host agent signal handler failed: {error}");
                    }
                    break;
                }
                _ = sigterm.recv() => {
                    break;
                }
            }
        }

        {
            let mut guard = agent.lock().await;
            if let Err(error) = guard.stop(Instant::now()) {
                eprintln!("OpenStream host agent shutdown failed: {error}");
            }
        }
        let shutdown_deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        loop {
            let stopped = {
                let mut guard = agent.lock().await;
                match guard.tick(Instant::now()) {
                    Ok(events) => log_events(&events),
                    Err(error) => eprintln!("OpenStream host agent shutdown tick failed: {error}"),
                }
                guard.state() == openstream_host_agent::ChildState::Stopped
            };
            if stopped {
                break;
            }
            if Instant::now() >= shutdown_deadline {
                eprintln!("OpenStream host agent shutdown failed: child reap deadline exceeded");
                break;
            }
            tokio::time::sleep(TICK_INTERVAL).await;
        }
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        endpoint.cleanup().map_err(|error| error.to_string())?;
        Ok(())
    }

    async fn serve_connection(
        mut stream: UnixStream,
        agent: Arc<Mutex<HostAgent>>,
        shutdown: watch::Sender<bool>,
    ) -> Result<(), IpcError> {
        loop {
            let request = tokio::time::timeout(
                IPC_READ_TIMEOUT,
                read_frame::<_, AgentIpcRequest>(&mut stream),
            )
            .await
            .map_err(|_| IpcError::Io(std::io::ErrorKind::TimedOut))??;
            let Some(request) = request else {
                return Ok(());
            };
            let is_shutdown = request.command == AgentIpcCommand::Shutdown;
            let response = handle_request(request, &agent).await;
            write_frame(&mut stream, &response).await?;
            if is_shutdown {
                let _ = shutdown.send(true);
                return Ok(());
            }
        }
    }

    async fn bind_endpoint(endpoint: &Endpoint) -> Result<UnixListener, String> {
        match endpoint.bind().await {
            Ok(listener) => Ok(listener),
            Err(IpcError::SocketInUse) => {
                let probe =
                    tokio::time::timeout(Duration::from_millis(250), endpoint.connect()).await;
                match probe {
                    Ok(Ok(_stream)) => Err("host-agent IPC endpoint is already active".to_string()),
                    Ok(Err(IpcError::Io(std::io::ErrorKind::ConnectionRefused)))
                    | Ok(Err(IpcError::Io(std::io::ErrorKind::NotFound))) => {
                        endpoint.cleanup().map_err(|error| error.to_string())?;
                        endpoint.bind().await.map_err(|error| error.to_string())
                    }
                    Ok(Err(error)) => Err(error.to_string()),
                    Err(_) => Err("host-agent IPC endpoint probe timed out".to_string()),
                }
            }
            Err(error) => Err(error.to_string()),
        }
    }

    async fn handle_request(
        request: AgentIpcRequest,
        agent: &Arc<Mutex<HostAgent>>,
    ) -> AgentIpcResponse {
        let request_id = request.request_id.clone();
        if request.version != HOST_AGENT_PROTOCOL_VERSION {
            return AgentIpcResponse::Error {
                version: HOST_AGENT_PROTOCOL_VERSION,
                request_id,
                code: HostErrorCode::InvalidConfig,
                retryable: false,
            };
        }

        if request.command == AgentIpcCommand::Health {
            let guard = agent.lock().await;
            return AgentIpcResponse::Health {
                version: HOST_AGENT_PROTOCOL_VERSION,
                request_id,
                health: guard.health(Instant::now()),
            };
        }

        // Build a settings-driven child configuration before taking the
        // agent mutex. Probing an encoder/capture backend can take seconds on
        // a wedged driver; holding the lifecycle lock while doing that would
        // make Health/Stop appear hung to the desktop shell.
        let prepared = match request.command.clone() {
            AgentIpcCommand::StartWithSettings { settings } => {
                Some(build_config_from_settings(*settings))
            }
            AgentIpcCommand::StartSession {
                pairing_file,
                settings,
            } => Some(
                build_config_from_settings(*settings).and_then(|mut startup| {
                    // Validated here, inside the agent, rather than trusted from
                    // the caller. The path arrived over a local socket; the file
                    // it names is a bearer capability, and the ownership and
                    // permission checks are what stop this command being a way
                    // to read an arbitrary file as one.
                    startup.config = approved_session_config(startup.config, &pairing_file)
                        .map_err(|error| error.to_string())?;
                    Ok(startup)
                }),
            ),
            _ => None,
        };
        // Only a session's own request spawns a host child. Every other start
        // enables hosting, which accepts sessions; see
        // `HostAgent::enable_hosting` for why the two are not the same.
        let starts_session = matches!(request.command, AgentIpcCommand::StartSession { .. });
        let mut guard = agent.lock().await;
        let now = Instant::now();
        let outcome = if let Some(prepared) = prepared {
            match prepared {
                Ok(startup) if startup.report.reason.is_none() => {
                    if starts_session {
                        guard
                            .replace_config(startup.config)
                            .and_then(|()| guard.start(now))
                    } else {
                        guard.enable_hosting_with(startup.config, now)
                    }
                }
                Ok(_) | Err(_) => Err(AgentError::InvalidConfig),
            }
        } else {
            match request.command {
                AgentIpcCommand::Start => guard.enable_hosting(now),
                AgentIpcCommand::Stop => guard.dispatch(HostAgentCommand::Stop, now),
                AgentIpcCommand::Tick => guard.dispatch(HostAgentCommand::Tick, now),
                AgentIpcCommand::Health
                | AgentIpcCommand::Shutdown
                | AgentIpcCommand::StartWithSettings { .. }
                | AgentIpcCommand::StartSession { .. } => {
                    guard.dispatch(HostAgentCommand::Shutdown, now)
                }
            }
        };
        match outcome {
            Ok(events) => {
                log_events(&events);
                AgentIpcResponse::Accepted {
                    version: HOST_AGENT_PROTOCOL_VERSION,
                    request_id,
                    events,
                }
            }
            Err(error) => {
                let code = error_code(guard.health(Instant::now()).last_error, error);
                AgentIpcResponse::Error {
                    version: HOST_AGENT_PROTOCOL_VERSION,
                    request_id,
                    code,
                    retryable: code.retryable(),
                }
            }
        }
    }

    /// The configuration for a session the desktop shell approved.
    ///
    /// It carries the session's pairing, and a deadline for the session's peer
    /// to arrive: the requester is already on its way, so one that never comes
    /// must not hold the host. See `APPROVED_SESSION_PEER_DEADLINE`.
    fn approved_session_config(
        config: HostAgentConfig,
        pairing_file: &str,
    ) -> Result<HostAgentConfig, AgentError> {
        config
            .with_pairing_file(pairing_file)?
            .with_peer_arrival_deadline(APPROVED_SESSION_PEER_DEADLINE)
    }

    fn error_code(_last_error: Option<HostErrorCode>, error: AgentError) -> HostErrorCode {
        match error {
            AgentError::InvalidConfig => HostErrorCode::InvalidConfig,
            AgentError::SpawnFailed => HostErrorCode::SpawnFailed,
            AgentError::ChildIo(_) => HostErrorCode::ChildFailed,
            AgentError::StopFailed => HostErrorCode::StopFailed,
            AgentError::UnsupportedPlatform => HostErrorCode::InvalidConfig,
        }
    }

    fn log_events(events: &[openstream_host_agent::HostAgentEvent]) {
        for event in events {
            eprintln!("OpenStream host agent event: {event:?}");
        }
    }

    fn build_config() -> Result<AgentStartup, String> {
        let mut settings = default_config();
        apply_environment_overrides(&mut settings).map_err(|error| error.to_string())?;
        build_config_from_settings(settings)
    }

    fn build_config_from_settings(settings: AppConfig) -> Result<AgentStartup, String> {
        settings.validate().map_err(|error| error.to_string())?;
        let explicit_child = env::var_os("OPENSTREAM_HOST_CHILD");
        let executable = explicit_child
            .clone()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("openstream-ffmpeg-host"));
        let ffmpeg = settings
            .advanced
            .ffmpeg_path
            .clone()
            .map(OsString::from)
            .or_else(|| env::var_os("OPENSTREAM_FFMPEG"));
        let native_drm_reachable = native_drm_reachable();
        let native_drm_usable =
            native_drm_usable_with(native_drm_reachable, explicit_child.is_some(), |name| {
                env::var(name).ok()
            });
        let report = run_preflight(
            &settings.host.capture,
            native_drm_reachable,
            native_drm_usable,
            env::var_os("DISPLAY").is_some(),
            env::var_os("PIPEWIRE_REMOTE").is_some() || env::var_os("WAYLAND_DISPLAY").is_some(),
            executable_available(ffmpeg.as_ref()),
        );
        if matches!(settings.host.capture, CaptureMode::Drm)
            && report.selected == HostBackend::Unavailable
        {
            return Err(
                "requested native DRM capture is unavailable; the probe, a native child, and OPENSTREAM_EXPERIMENTAL_NATIVE_DRM=1 are required"
                    .to_string(),
            );
        }
        let mut config = HostAgentConfig::from_settings(&settings, executable)
            .map_err(|error| error.to_string())?
            .with_backend(report.selected.label())
            .map_err(|error| error.to_string())?;
        // Only require a heartbeat from a child that publishes one. The native
        // DRM child does not, so configuring it there would judge a working
        // host as silent and restart it forever.
        if report.selected.publishes_frame_heartbeat() {
            let heartbeat_path = frame_heartbeat_path()?;
            config = config
                .with_frame_heartbeat_file(heartbeat_path)
                .map_err(|error| error.to_string())?;
        }
        let selected_capture = match report.selected {
            HostBackend::FfmpegX11 => Some("x11grab"),
            HostBackend::FfmpegPipewire => Some("pipewire"),
            HostBackend::FfmpegFallback | HostBackend::NativeDrm | HostBackend::Unavailable => None,
        };
        if let Some(capture) = selected_capture {
            config = config
                .with_runtime_env("OPENSTREAM_CAPTURE_BACKEND", capture)
                .map_err(|error| error.to_string())?;
        }
        if let Some(value) = ffmpeg {
            config = config
                .with_runtime_env("OPENSTREAM_FFMPEG", value.to_string_lossy())
                .map_err(|error| error.to_string())?;
        }
        if let Some(path) = pairing_file_from_environment_with(|name| env::var_os(name)) {
            config = config
                .with_pairing_file(path)
                .map_err(|error| error.to_string())?;
        }
        Ok(AgentStartup {
            config,
            report,
            host_enabled: settings.host.enabled,
        })
    }

    fn pairing_file_from_environment_with(
        environment: impl Fn(&str) -> Option<OsString>,
    ) -> Option<PathBuf> {
        environment("OPENSTREAM_PAIRING_FILE").map(PathBuf::from)
    }

    fn native_drm_reachable() -> bool {
        native_drm_reachable_with(
            cfg!(target_os = "linux"),
            native_drm_probe_ready(),
            |name| env::var(name).ok(),
        )
    }

    fn native_drm_reachable_with(
        platform_supported: bool,
        probe_ready: bool,
        environment: impl Fn(&str) -> Option<String>,
    ) -> bool {
        if !platform_supported {
            return false;
        }
        if probe_ready {
            return true;
        }
        let developer_override =
            environment("OPENSTREAM_DEVELOPER_OVERRIDE").as_deref() == Some("1");
        let assume_native_drm =
            environment("OPENSTREAM_DEVELOPER_ASSUME_NATIVE_DRM").as_deref() == Some("1");
        if developer_override && assume_native_drm {
            // Unsafe by design: this developer-only escape hatch asserts that
            // native DRM works even though the real probe could not prove it.
            eprintln!(
                "OpenStream host agent warning: unsafe developer assumption is bypassing the native DRM readiness probe"
            );
            return true;
        }
        false
    }

    fn native_drm_usable_with(
        native_drm_reachable: bool,
        native_child_configured: bool,
        environment: impl Fn(&str) -> Option<String>,
    ) -> bool {
        native_drm_reachable
            && native_child_configured
            && environment("OPENSTREAM_EXPERIMENTAL_NATIVE_DRM").as_deref() == Some("1")
    }

    #[cfg(target_os = "linux")]
    fn native_drm_probe_ready() -> bool {
        lowlat::display::native_drm_probe().is_ready()
    }

    #[cfg(not(target_os = "linux"))]
    const fn native_drm_probe_ready() -> bool {
        false
    }

    fn executable_available(program: Option<&OsString>) -> bool {
        let program = program.map_or_else(|| OsString::from("ffmpeg"), OsString::clone);
        std::process::Command::new(program)
            .arg("-version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    fn socket_path() -> Result<PathBuf, String> {
        if let Some(path) = env::var_os("OPENSTREAM_HOST_AGENT_SOCKET") {
            return Ok(PathBuf::from(path));
        }
        let base = env::var_os("XDG_RUNTIME_DIR")
            .or_else(|| {
                env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache").into_os_string())
            })
            .unwrap_or_else(|| OsString::from("/tmp"));
        let base = PathBuf::from(base);
        Ok(base.join("openstream").join("host-agent.sock"))
    }

    fn frame_heartbeat_path() -> Result<PathBuf, String> {
        let socket = socket_path()?;
        let parent = socket
            .parent()
            .ok_or_else(|| "host-agent socket has no parent".to_string())?;
        if let Ok(metadata) = std::fs::symlink_metadata(parent) {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("host-agent runtime directory is not a private directory".to_string());
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err("host-agent runtime directory is a reparse point".to_string());
                }
            }
        }
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("could not create host-agent runtime directory: {error}"))?;
        let metadata = std::fs::symlink_metadata(parent)
            .map_err(|error| format!("could not inspect host-agent runtime directory: {error}"))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("host-agent runtime directory is not a directory".to_string());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err("host-agent runtime directory is a reparse point".to_string());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err("host-agent runtime directory has the wrong owner".to_string());
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                |error| format!("could not protect host-agent runtime directory: {error}"),
            )?;
        }
        Ok(parent.join("host-frame.heartbeat"))
    }

    #[cfg(test)]
    mod tests {
        use super::{
            approved_session_config, error_code, native_drm_reachable_with, native_drm_usable_with,
            pairing_file_from_environment_with,
        };
        use openstream_host_agent::{
            APPROVED_SESSION_PEER_DEADLINE, AgentError, HostAgentConfig, HostBackend,
            HostErrorCode, run_preflight,
        };
        use openstream_settings::default_config;
        use std::ffi::OsString;
        use std::fs;
        use std::path::PathBuf;

        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        fn private_pairing_file(label: &str) -> PathBuf {
            let path = std::env::temp_dir().join(format!(
                "openstream-host-agent-{label}-{}-{}.json",
                std::process::id(),
                std::thread::current().name().unwrap_or("test")
            ));
            fs::write(&path, b"{}\n").expect("write pairing fixture");
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("protect pairing fixture");
            path
        }

        #[test]
        fn persistent_agent_ignores_raw_pairing_json_and_accepts_private_file_path() {
            let path = private_pairing_file("environment-boundary");
            let path_value = path.as_os_str().to_owned();
            let environment = |name: &str| match name {
                "OPENSTREAM_PAIRING_FILE" => Some(path_value.clone()),
                "OPENSTREAM_PAIRING_JSON" => Some(OsString::from("raw-token-sentinel")),
                _ => None,
            };

            let projected =
                pairing_file_from_environment_with(environment).expect("pairing file path");

            assert_eq!(projected, path);
            fs::remove_file(path).expect("remove pairing fixture");
        }

        /// A session the shell approved carries its pairing and a deadline
        /// for its peer, so an approval nobody follows up cannot hold the
        /// host. A configuration with neither, as the agent's own startup
        /// one is, waits for its peer for ever.
        #[test]
        fn an_approved_session_is_given_a_peer_arrival_deadline() {
            let path = private_pairing_file("approved-session");
            let config = HostAgentConfig::from_settings(&default_config(), "host").expect("config");
            assert_eq!(config.peer_arrival_deadline(), None);

            let session = approved_session_config(config, path.to_str().expect("utf-8 path"))
                .expect("approved session config");

            assert_eq!(
                session.peer_arrival_deadline(),
                Some(APPROVED_SESSION_PEER_DEADLINE)
            );
            assert!(session.child().pairing_file().is_some());
            fs::remove_file(path).expect("remove pairing fixture");
        }

        #[test]
        fn persistent_agent_does_not_project_raw_pairing_json_without_a_file() {
            let environment = |name: &str| {
                (name == "OPENSTREAM_PAIRING_JSON").then(|| OsString::from("raw-token-sentinel"))
            };

            assert_eq!(pairing_file_from_environment_with(environment), None);
        }

        #[test]
        fn persistent_agent_rejects_relative_or_non_private_pairing_files() {
            let relative_environment = |name: &str| {
                (name == "OPENSTREAM_PAIRING_FILE").then(|| OsString::from("relative-pairing.json"))
            };
            let config = HostAgentConfig::from_settings(&default_config(), "host").expect("config");
            assert!(
                config
                    .clone()
                    .with_pairing_file(
                        pairing_file_from_environment_with(relative_environment)
                            .expect("relative path")
                    )
                    .is_err()
            );

            let path = private_pairing_file("insecure-permissions");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
                .expect("make pairing fixture insecure");
            let path_value = path.as_os_str().to_owned();
            let permissive_environment =
                |name: &str| (name == "OPENSTREAM_PAIRING_FILE").then(|| path_value.clone());
            assert!(
                config
                    .with_pairing_file(
                        pairing_file_from_environment_with(permissive_environment)
                            .expect("insecure path")
                    )
                    .is_err()
            );
            fs::remove_file(path).expect("remove pairing fixture");
        }

        #[test]
        fn current_typed_error_wins_over_stale_health_error() {
            assert_eq!(
                error_code(
                    Some(HostErrorCode::LifetimeExceeded),
                    AgentError::StopFailed,
                ),
                HostErrorCode::StopFailed
            );
        }

        #[test]
        fn legacy_native_drm_flag_cannot_override_an_unreachable_probe() {
            let environment =
                |name: &str| (name == "OPENSTREAM_NATIVE_DRM_READY").then_some("1".to_string());
            let native_drm_reachable = native_drm_reachable_with(true, false, environment);
            let settings = default_config();
            let report = run_preflight(
                &settings.host.capture,
                native_drm_reachable,
                false,
                true,
                false,
                true,
            );

            assert!(!native_drm_reachable);
            assert_eq!(report.selected, HostBackend::FfmpegX11);
        }

        #[test]
        fn native_drm_probe_can_select_native_backend() {
            let settings = default_config();
            let report = run_preflight(&settings.host.capture, true, true, true, false, true);

            assert_eq!(report.selected, HostBackend::NativeDrm);
        }

        #[test]
        fn native_drm_requires_explicit_pipeline_enablement_and_child() {
            let no_enablement = |_: &str| None;
            assert!(!native_drm_usable_with(true, true, no_enablement));

            let enablement_only = |name: &str| {
                (name == "OPENSTREAM_EXPERIMENTAL_NATIVE_DRM").then_some("1".to_string())
            };
            assert!(!native_drm_usable_with(false, true, enablement_only));
            assert!(!native_drm_usable_with(true, false, enablement_only));

            assert!(native_drm_usable_with(true, true, enablement_only));
        }

        #[test]
        fn developer_native_drm_assumption_requires_override_mode() {
            let assumption_only = |name: &str| {
                (name == "OPENSTREAM_DEVELOPER_ASSUME_NATIVE_DRM").then_some("1".to_string())
            };
            assert!(!native_drm_reachable_with(true, false, assumption_only));

            let explicit_override = |name: &str| match name {
                "OPENSTREAM_DEVELOPER_OVERRIDE" | "OPENSTREAM_DEVELOPER_ASSUME_NATIVE_DRM" => {
                    Some("1".to_string())
                }
                _ => None,
            };
            assert!(native_drm_reachable_with(true, false, explicit_override));
        }

        #[test]
        fn unsupported_platform_rejects_developer_native_drm_assumption() {
            let explicit_override = |name: &str| match name {
                "OPENSTREAM_DEVELOPER_OVERRIDE" | "OPENSTREAM_DEVELOPER_ASSUME_NATIVE_DRM" => {
                    Some("1".to_string())
                }
                _ => None,
            };

            assert!(!native_drm_reachable_with(false, false, explicit_override));
        }
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() {
    // Answer --version before anything starts. A release binary that cannot
    // say what it is gives the packaging gate nothing to check, and starting
    // a server in reply to a version query is worse than staying silent.
    if std::env::args()
        .skip(1)
        .any(|argument| argument == "--version")
    {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Err(error) = unix_main::run().await {
        eprintln!("OpenStream host agent failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("OpenStream host agent requires a Unix local IPC platform");
    std::process::exit(2);
}
