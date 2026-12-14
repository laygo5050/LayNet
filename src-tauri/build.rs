fn main() {
    // 库测试会链上 Tauri 的 TaskDialogIndirect。没有 comctl32 v6 清单时，
    // 加载器找到的是 v5，测试进程在入口就失败。
    // `cargo:rustc-link-arg` 对所有链接目标生效，包括正式的 laynet.exe，不只是测试。
    // 正式产物内嵌的 RT_MANIFEST #1 仍是 Tauri 默认清单（已含 Common-Controls v6），
    // 与安装版一致。测试可执行文件没有这份应用清单，靠下面这条参数带上同一依赖。
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!(
            "cargo:rustc-link-arg=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        );
    }
    tauri_build::build()
}
