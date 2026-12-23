//! Toasts through WinRT. The installer gives the Start menu shortcut the bundle
//! identifier as its AppUserModelID, which is all Windows needs to show them.

use windows::{
    core::{Result, HSTRING},
    Data::Xml::Dom::XmlDocument,
    UI::Notifications::{ToastNotification, ToastNotificationManager},
};

/// One slot: a newer message replaces the older one in the notification center.
const TAG: &str = "protection";

// A click opens the `offveil:` protocol that windows/hooks.nsh registers. The
// second instance it starts hands over to the running one, which shows the
// panel. In-process click events would only cover the banner: Windows does not
// deliver them once the toast has moved to the notification center.
const TEMPLATE: &str = "<toast activationType=\"protocol\" launch=\"offveil:open\"><visual>\
    <binding template=\"ToastGeneric\"><text/><text/></binding></visual></toast>";

pub fn show(app_id: &str, title: &str, body: &str) -> std::result::Result<(), String> {
    show_toast(app_id, title, body).map_err(|e| e.to_string())
}

fn show_toast(app_id: &str, title: &str, body: &str) -> Result<()> {
    let xml = XmlDocument::new()?;
    xml.LoadXml(&HSTRING::from(TEMPLATE))?;
    let lines = xml.GetElementsByTagName(&HSTRING::from("text"))?;
    for (index, line) in [title, body].into_iter().enumerate() {
        lines
            .Item(index as u32)?
            .SetInnerText(&HSTRING::from(line))?;
    }
    let toast = ToastNotification::CreateToastNotification(&xml)?;
    toast.SetTag(&HSTRING::from(TAG))?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(app_id))?.Show(&toast)
}
