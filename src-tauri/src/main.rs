// Launch the desktop GUI without a console in local and release builds.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

fn main() {
    whiteaesther_lib::run()
}
