use std::{fs, io::ErrorKind, path::Path};

pub(crate) fn on_ac_power() -> bool {
    has_online_supply(Path::new("/sys/class/power_supply"))
}

fn has_online_supply(root: &Path) -> bool {
    fs::read_dir(root).is_ok_and(|supplies| {
        supplies.flatten().any(|supply| {
            let path = supply.path();
            let Ok(kind) = fs::read_to_string(path.join("type")) else {
                return false;
            };
            if !matches!(
                kind.trim(),
                "Mains"
                    | "USB"
                    | "USB_DCP"
                    | "USB_CDP"
                    | "USB_ACA"
                    | "USB_C"
                    | "USB_PD"
                    | "USB_PD_DRP"
                    | "BrickID"
                    | "Wireless"
            ) {
                return false;
            }
            // Drivers may omit scope. A peripheral supply must not count as host power.
            match fs::read_to_string(path.join("scope")) {
                Ok(scope) if scope.trim() == "System" => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                _ => return false,
            }
            fs::read_to_string(path.join("online")).is_ok_and(|online| online.trim() == "1")
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_online_host_supplies_count_as_ac() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!("cryptofile-power-{}", std::process::id()));
        assert!(!has_online_supply(&root));
        fs::create_dir(&root)?;
        let path = root.join("supply");
        let result = (|| {
            assert!(!has_online_supply(&root));
            fs::create_dir(&path)?;
            for (kind, scope, online, expected) in [
                ("Mains", None, None, false),
                ("Mains", None, Some("0"), false),
                ("Mains", None, Some("2"), false),
                ("Mains", None, Some("1"), true),
                ("USB_PD", Some("System"), Some("1"), true),
                ("USB", Some("Device"), Some("1"), false),
                ("Mains", Some("Unknown"), Some("1"), false),
                ("Battery", None, Some("1"), false),
                ("UPS", None, Some("1"), false),
                ("Unknown", None, Some("1"), false),
            ] {
                fs::write(path.join("type"), format!("{kind}\n"))?;
                if let Some(scope) = scope {
                    fs::write(path.join("scope"), format!("{scope}\n"))?;
                }
                if let Some(online) = online {
                    fs::write(path.join("online"), format!("{online}\n"))?;
                }
                assert_eq!(
                    has_online_supply(&root),
                    expected,
                    "{kind} {scope:?} {online:?}"
                );
                if scope.is_some() {
                    fs::remove_file(path.join("scope"))?;
                }
            }
            Ok(())
        })();
        result.and(fs::remove_dir_all(root))
    }
}
