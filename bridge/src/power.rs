#[cfg(windows)]
#[derive(Default)]
#[repr(C)]
struct SystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
}

#[cfg(any(windows, test))]
fn is_ac_online(success: bool, ac_line_status: u8) -> bool {
    success && ac_line_status == 1
}

#[cfg(windows)]
pub(crate) fn on_ac_power() -> bool {
    let mut status = SystemPowerStatus::default();
    // SAFETY: status is writable and matches Win32 SYSTEM_POWER_STATUS.
    let success = unsafe { GetSystemPowerStatus(&mut status) } != 0;
    is_ac_online(success, status.ac_line_status)
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::on_ac_power;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::on_ac_power;

#[cfg(test)]
mod tests {
    use super::is_ac_online;

    #[test]
    fn only_successful_online_status_allows_ac_power() {
        assert!(is_ac_online(true, 1));
        for status in [0, 1, 2, 255] {
            assert!(!is_ac_online(false, status));
        }
        for status in [0, 2, 255] {
            assert!(!is_ac_online(true, status));
        }
    }
}
