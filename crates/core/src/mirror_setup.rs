use super::*;
const URL: &str = "https://hyperconnect.hyperos.mi.com/hyper-connect/HyperConnect_AI.exe";
const SIZE: u64 = 427553080;
const SHA: &str = "5ae23842c02470c95a18ddbd507d606ce5bca9c61295637cc06174ab1358befa";

fn candidates() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut dirs = vec![
        mirror_runtime_dir(),
        module_install_dir(MODULE_ID_MIRROR).join("Xiaomi"),
    ];
    let mut roots = vec![];
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        roots.push(parent.to_owned());
    }
    if let Some(u) = directories::UserDirs::new() {
        roots.extend(
            [u.download_dir(), u.desktop_dir()]
                .into_iter()
                .flatten()
                .map(Path::to_owned),
        );
    }
    let mut installers = vec![];
    for root in &roots {
        for file in fs::read_dir(root).into_iter().flatten().flatten() {
            let name = file.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("hyperconnect")
                && name.ends_with(".exe")
                && file.file_type().is_ok_and(|t| t.is_file())
                && file.metadata().is_ok_and(|m| m.len() == SIZE)
            {
                installers.push(file.path());
            }
        }
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(base) = std::env::var_os(key) {
            let base = PathBuf::from(base);
            roots.push(base.join("Programs"));
            roots.push(base);
        }
    }
    for base in roots {
        for sub in [
            "",
            "Xiaomi",
            "HyperConnect",
            "Xiaomi/HyperConnect",
            "Xiaomi HyperConnect",
            "小米互联",
            "小米电脑管家",
            "mi-mirror/Xiaomi",
            "modules/mi-mirror/Xiaomi",
        ] {
            let dir = base.join(sub);
            dirs.push(dir.join("resources/native-interconnect/win32"));
            dirs.push(dir);
        }
    }
    (dirs, installers)
}

async fn download(file: &mut fs::File, progress: &dyn Fn(String)) -> Result<()> {
    let mut response = Client::builder()
        .https_only(true)
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(45))
        .timeout(Duration::from_secs(1800))
        .build()?
        .get(URL)
        .send()
        .await?
        .error_for_status()?;
    ensure!(
        response.content_length().is_none_or(|n| n == SIZE),
        "官网安装包大小已变更，请更新模块后重试"
    );
    let mut hash = Sha256::new();
    let mut count = 0;
    let mut pct = 0;
    while let Some(bytes) = response.chunk().await? {
        count += bytes.len() as u64;
        ensure!(count <= SIZE, "官网安装包超过预期大小");
        file.write_all(&bytes)?;
        hash.update(&bytes);
        if count * 100 / SIZE > pct {
            pct = count * 100 / SIZE;
            progress(format!("从小米官网下载中 {pct}%（约 408 MB）"));
        }
    }
    ensure!(
        count == SIZE && hex::encode(hash.finalize()) == SHA,
        "官网安装包与已验证版本不符，已停止提取"
    );
    file.flush()?;
    Ok(())
}

pub fn prepare(
    extractor: &Path,
    manifest: &Path,
    runtime: &Path,
    progress: impl Fn(String),
) -> Result<()> {
    let run = |source: Option<&Path>| -> Result<()> {
        let mut cmd = std::process::Command::new(extractor);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        cmd.arg("--manifest")
            .arg(manifest)
            .arg("--out")
            .arg(runtime)
            .arg("--json");
        if let Some(src) = source {
            cmd.arg("--source").arg(src);
        } else {
            cmd.arg("--verify-only");
        }
        let out = cmd.output().context("无法启动妙享提取器")?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stdout);
            let detail = msg
                .lines()
                .rev()
                .find_map(|line| {
                    let value: serde_json::Value = serde_json::from_str(line).ok()?;
                    value.get("message")?.as_str().map(str::to_owned)
                })
                .unwrap_or_else(|| {
                    String::from_utf8_lossy(&out.stderr)
                        .chars()
                        .take(250)
                        .collect()
                });
            bail!("组件提取或校验失败（{}）{detail}", out.status);
        }
        Ok(())
    };
    progress("正在检查本机妙享组件…".into());
    if runtime.join("MiScreenShare.exe").is_file() && run(None).is_ok() {
        return Ok(());
    }
    let (dirs, installers) = candidates();
    for dir in dirs {
        if dir != runtime && dir.join("MiScreenShare.exe").is_file() && run(Some(&dir)).is_ok() {
            return Ok(());
        }
    }
    progress("正在检查本机小米互联安装包…".into());
    for path in installers {
        if sha256_file_hex(&path).is_ok_and(|h| h == SHA) {
            progress("正在从本机安装包提取并校验组件…".into());
            return run(Some(&path));
        }
    }
    progress("正在连接小米官网，准备下载约 408 MB…".into());
    let tmp = paths::modules_dir().join(".tmp");
    fs::create_dir_all(&tmp)?;
    let path = tmp.join(format!("xiaomi-{}.exe", uuid::Uuid::new_v4()));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    let result = (|| {
        let res = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(download(&mut file, &progress));
        drop(file);
        res.context("小米官网下载失败")?;
        progress("下载完成，正在提取并校验签名…".into());
        run(Some(&path))
    })();
    let _ = fs::remove_file(path);
    result
}
