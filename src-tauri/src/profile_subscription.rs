use std::io::{Read, Write};
use std::process::{Command, Stdio};

#[tauri::command]
pub async fn fetch_aether_subscription(source: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || fetch(&source))
        .await
        .map_err(|_| "Could not read Aether subscription".to_string())?
}

fn fetch(source: &str) -> Result<String, String> {
    const LIMIT: u64 = 512 * 1024;
    let failed = || "Could not read Aether subscription".to_string();
    let url = tauri::Url::parse(source).map_err(|_| failed())?;
    if source.len() > 4096
        || url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(failed());
    }
    #[cfg(windows)]
    let mut command = {
        use std::os::windows::process::CommandExt;
        let root = std::env::var_os("SystemRoot").ok_or_else(failed)?;
        let mut command = Command::new(
            std::path::PathBuf::from(root)
                .join("System32")
                .join("curl.exe"),
        );
        command.creation_flags(0x08000000); // Keep the Windows console hidden.
        command
    };
    #[cfg(not(windows))]
    let mut command = Command::new("curl");
    let mut child = command
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--location",
            "--max-redirs",
            "4",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "15",
            "--max-filesize",
            "524288",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| failed())?;
    // The feed URL may contain an access token. Keep it out of the process arguments.
    let escaped = url.as_str().replace('\\', "\\\\").replace('"', "\\\"");
    let written = writeln!(child.stdin.take().unwrap(), "url = \"{escaped}\"");
    if written.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(failed());
    }
    let mut body = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(LIMIT + 1)
        .read_to_end(&mut body);
    if read.is_err() || body.len() as u64 > LIMIT {
        let _ = child.kill();
        let _ = child.wait();
        return Err(failed());
    }
    if !child.wait().map_err(|_| failed())?.success() {
        return Err(failed());
    }
    String::from_utf8(body).map_err(|_| failed())
}
