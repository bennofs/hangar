use std::fmt;

#[derive(Debug)]
pub struct Disconnected(pub &'static str);

impl fmt::Display for Disconnected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Disconnected {}

pub fn temporary(err: &anyhow::Error) -> bool {
    err.is::<Disconnected>()
        || err
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|e| e.is_connect() || e.is_timeout() || e.is_request())
}

pub fn message(err: &anyhow::Error) -> String {
    // Preserve operation and file context, but keep library diagnostics private.
    let mut parts = Vec::new();
    for cause in err.chain() {
        if let Some(http) = cause.downcast_ref::<reqwest::Error>() {
            let reason = if http.is_timeout() {
                "Weirwall took too long to respond. Check your connection and try again"
            } else if http.is_decode() {
                "Weirwall sent an invalid response. Check WEIRWALL_URL"
            } else if http.is_builder() {
                "Could not prepare the Weirwall request. Check WEIRWALL_URL and WEIRWALL_TOKEN"
            } else {
                "Could not reach Weirwall. Check your connection and WEIRWALL_URL"
            };
            parts.push(reason.to_owned());
            break;
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            let text = io.to_string();
            parts.push(
                text.split_once(" (os error ")
                    .map_or(text.as_str(), |(msg, _)| msg)
                    .to_owned(),
            );
            break;
        }
        if cause.is::<serde_json::Error>() || cause.is::<serde_cbor::Error>() {
            parts.push("The data was incomplete or in an unexpected format".into());
            break;
        }
        parts.push(cause.to_string());
    }
    parts.join(": ")
}

#[derive(Debug)]
pub struct Busy;
impl fmt::Display for Busy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Another terminal is attached. Detach it with Ctrl-P Ctrl-Q first")
    }
}
impl std::error::Error for Busy {}

// Pasiv also forwards failures from its connection to the guest.
pub fn remote(message: &str) -> anyhow::Error {
    match message.trim() {
        "EOF while parsing a value" | "workload disconnected" => {
            Disconnected("Pasiv lost contact with the VM").into()
        }
        "workload already attached" => Busy.into(),
        "agent unavailable" => anyhow::anyhow!(
            "The VM is stopped or its guest agent is unavailable. Check its status with pasiv ls"
        ),
        "no running main workload" => anyhow::anyhow!(
            "There is no running workload to attach to. Check the pod with pasiv inspect"
        ),
        "" => anyhow::anyhow!("Pasiv could not complete the request and gave no reason"),
        other => anyhow::anyhow!("{other}"),
    }
}
