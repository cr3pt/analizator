fn main() {
    // Use the ABI selected by PyO3, including for cross builds.
    let config = pyo3_build_config::get();
    let abi = config.target_abi();
    println!(
        "cargo:rustc-env=RESULTS_ABI={:?}-{}-{}",
        abi.implementation(),
        abi.version(),
        config.is_free_threaded()
    );
}
