//! Native gateway LaunchAgent (`Step::GatewayAgent`) and native gateway startup
//! (`Step::Gateway` fix). Launches `sw-vpnd native <settings>` at login.

use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use sw_compute::ProcessRequest;

use crate::gateway::Gateway;
use crate::host::native_profile::load_native_settings;
use crate::host::{NativeHostSteps, StepError, is_executable, write_public};
use crate::protocol::{Action, Request};
use crate::setup::StepReading;

pub(crate) const NATIVE_AGENT_LABEL: &str = "dev.fairlycertain.somewhere.vpn-native";
pub(crate) const LEGACY_AGENT_LABEL: &str = "com.legacy.somewhere-vpn-native";

pub(crate) fn launch_agent_plist(host: &NativeHostSteps, label: &str) -> PathBuf {
    host.home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist"))
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn agent_program(document: &str) -> Option<String> {
    let (_, rest) = document.split_once("<key>ProgramArguments</key>")?;
    let (_, rest) = rest.split_once("<string>")?;
    let (program, _) = rest.split_once("</string>")?;
    Some(
        program
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\""),
    )
}

pub(crate) async fn check_gateway_agent(host: &NativeHostSteps) -> StepReading {
    let settings = host.native_settings_path();
    if let Err(err) = load_native_settings(&settings) {
        return StepReading::lacks(err);
    }
    let plist = launch_agent_plist(host, NATIVE_AGENT_LABEL);
    let Ok(data) = std::fs::read_to_string(&plist) else {
        return StepReading::lacks("not installed");
    };
    if !data.contains(&xml_escape(&settings.to_string_lossy())) {
        return StepReading::lacks("runs another settings file");
    }
    let Some(program) = agent_program(&data) else {
        return StepReading::lacks("runs a gateway binary that is no longer there");
    };
    let prog_path = Path::new(&program);
    if !prog_path.is_absolute() || !is_executable(prog_path) {
        return StepReading::lacks("runs a gateway binary that is no longer there");
    }
    let Ok(uid) = host.local_uid().await else {
        return StepReading::lacks("installed but not loaded");
    };
    let loaded = host
        .runner
        .run(ProcessRequest {
            program: "launchctl".into(),
            args: vec!["print".into(), format!("gui/{uid}/{NATIVE_AGENT_LABEL}")],
            stdin: None,
            timeout: SignedDuration::from_secs(10),
            output_cap: 16 << 10,
        })
        .await
        .is_ok_and(|out| out.status == 0);
    if !loaded {
        return StepReading::lacks("installed but not loaded");
    }
    StepReading::holds("starts at login")
}

pub(crate) async fn fix_gateway_agent(host: &NativeHostSteps) -> Result<(), StepError> {
    let settings = host.native_settings_path();
    let _ = load_native_settings(&settings).map_err(StepError::Failed)?;
    let vpnd = host.companion("sw-vpnd").ok_or_else(|| {
        StepError::Failed(
            "no sw-vpnd beside forged or on PATH; make install-local installs it".into(),
        )
    })?;
    let uid = host.local_uid().await?;
    let domain = format!("gui/{uid}");
    let plist = launch_agent_plist(host, NATIVE_AGENT_LABEL);
    let log_path = host
        .home
        .join("Library")
        .join("Logs")
        .join("forge-vpn-native.log");
    let _ = host
        .runner
        .run(ProcessRequest {
            program: "launchctl".into(),
            args: vec!["bootout".into(), format!("{domain}/{NATIVE_AGENT_LABEL}")],
            stdin: None,
            timeout: SignedDuration::from_secs(15),
            output_cap: 16 << 10,
        })
        .await;
    let doc = format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "\t<key>Label</key>\n",
            "\t<string>{label}</string>\n",
            "\t<key>ProgramArguments</key>\n",
            "\t<array>\n",
            "\t\t<string>{vpnd}</string>\n",
            "\t\t<string>native</string>\n",
            "\t\t<string>{settings}</string>\n",
            "\t</array>\n",
            "\t<key>EnvironmentVariables</key>\n",
            "\t<dict>\n",
            "\t\t<key>PATH</key>\n",
            "\t\t<string>/usr/local/bin:/usr/local/sbin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin</string>\n",
            "\t</dict>\n",
            "\t<key>RunAtLoad</key>\n",
            "\t<true/>\n",
            "\t<key>KeepAlive</key>\n",
            "\t<true/>\n",
            "\t<key>ThrottleInterval</key>\n",
            "\t<integer>30</integer>\n",
            "\t<key>StandardOutPath</key>\n",
            "\t<string>{log}</string>\n",
            "\t<key>StandardErrorPath</key>\n",
            "\t<string>{log}</string>\n",
            "</dict>\n",
            "</plist>\n"
        ),
        label = NATIVE_AGENT_LABEL,
        vpnd = xml_escape(&vpnd.to_string_lossy()),
        settings = xml_escape(&settings.to_string_lossy()),
        log = xml_escape(&log_path.to_string_lossy()),
    );
    write_public(&plist, doc.as_bytes())?;
    let out = host
        .runner
        .run(ProcessRequest {
            program: "launchctl".into(),
            args: vec![
                "bootstrap".into(),
                domain,
                plist.to_string_lossy().into_owned(),
            ],
            stdin: None,
            timeout: SignedDuration::from_secs(15),
            output_cap: 16 << 10,
        })
        .await
        .map_err(|e| {
            StepError::Failed(format!(
                "launchctl could not start the native gateway agent: {e}"
            ))
        })?;
    if out.status != 0 {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(StepError::Failed(format!(
            "launchctl could not start the native gateway agent: {stderr}"
        )));
    }
    Ok(())
}

pub(crate) async fn fix_native_gateway(
    host: &NativeHostSteps,
    gateway: Option<&Gateway>,
) -> Result<(), StepError> {
    let gateway = gateway.ok_or_else(|| {
        StepError::Failed("the native placement has no gateway Forge can reach".into())
    })?;
    let uid = host.local_uid().await?;
    let out = host
        .runner
        .run(ProcessRequest {
            program: "launchctl".into(),
            args: vec![
                "kickstart".into(),
                format!("gui/{uid}/{NATIVE_AGENT_LABEL}"),
            ],
            stdin: None,
            timeout: SignedDuration::from_secs(15),
            output_cap: 16 << 10,
        })
        .await
        .map_err(|_| {
            StepError::Failed("the native gateway is not installed; run sw vpn setup".into())
        })?;
    if out.status != 0 {
        return Err(StepError::Failed(
            "the native gateway is not installed; run sw vpn setup".into(),
        ));
    }
    let deadline = host.clock.now() + SignedDuration::from_mins(3);
    loop {
        if gateway.control(&Request::new(Action::Status)).await.is_ok()
            && let Ok(rules) = gateway.rules(None).await
            && !rules.dns_address.is_empty()
        {
            return Ok(());
        }
        if host.clock.now() >= deadline {
            return Err(StepError::Failed(
                "running, but not on the tailnet yet; accept any macOS permission prompt for forge"
                    .into(),
            ));
        }
        host.clock.sleep(SignedDuration::from_secs(1)).await;
    }
}
