#[cfg(windows)]
#[test]
#[ignore = "requires the installed extension and a local Xiaomi installer"]
fn mirror_local_and_reuse() {
    use mi_core::modules::*;
    let base = module_install_dir(MODULE_ID_MIRROR);
    let temp = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    let setup = || {
        mirror_setup::prepare(
            &base.join("mi-mirror-extract.exe"),
            &base.join("module-manifest.json"),
            &temp,
            |msg| {
                println!("{msg}");
                assert!(!msg.contains("连接小米官网"));
            },
        )
    };
    setup().unwrap();
    let lock = temp.join("components.lock.json");
    let first = std::fs::metadata(&lock).unwrap().modified().unwrap();
    setup().unwrap();
    assert_eq!(first, std::fs::metadata(&lock).unwrap().modified().unwrap());
    std::fs::remove_dir_all(temp).unwrap();
}
