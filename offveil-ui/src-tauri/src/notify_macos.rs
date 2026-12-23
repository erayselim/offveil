//! Notifications through the UserNotifications framework.

use block2::{DynBlock, RcBlock};
use objc2::{
    define_class, msg_send, rc::Retained, runtime::ProtocolObject, AnyThread, DefinedClass,
};
use objc2_foundation::{NSBundle, NSObject, NSObjectProtocol, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent,
    UNNotificationRequest, UNNotificationResponse, UNNotificationSettings,
    UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use std::{ptr::NonNull, sync::mpsc, time::Duration};

/// One slot: a newer message replaces the older one in the notification center.
const IDENTIFIER: &str = "protection";

define_class!(
    // SAFETY: NSObject has no subclassing requirements and Delegate does not
    // implement Drop.
    #[unsafe(super(NSObject))]
    #[name = "OffveilNotificationDelegate"]
    #[ivars = Box<dyn Fn() + Send + Sync>]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(
            &self,
            _center: &UNUserNotificationCenter,
            _response: &UNNotificationResponse,
            done: &DynBlock<dyn Fn()>,
        ) {
            (self.ivars())();
            done.call(());
        }
    }
);

/// The framework aborts the process when it runs outside an app bundle.
fn center() -> Option<Retained<UNUserNotificationCenter>> {
    NSBundle::mainBundle().bundleIdentifier()?;
    Some(UNUserNotificationCenter::currentNotificationCenter())
}

pub fn init(on_click: impl Fn() + Send + Sync + 'static) {
    let Some(center) = center() else { return };
    let delegate = Delegate::alloc().set_ivars(Box::new(on_click) as Box<dyn Fn() + Send + Sync>);
    // SAFETY: plain NSObject init.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    // The center holds its delegate weakly; this one lives as long as the app.
    std::mem::forget(delegate);
}

pub fn show(_app_id: &str, title: &str, body: &str) -> Result<(), String> {
    let center = center().ok_or("notifications need the app bundle")?;
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(body));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(IDENTIFIER),
        &content,
        None,
    );
    center.addNotificationRequest_withCompletionHandler(&request, None);
    Ok(())
}

/// Asks once: macOS shows the prompt only while the answer is still open.
pub fn request_permission() {
    if let Some(center) = center() {
        center.requestAuthorizationWithOptions_completionHandler(
            UNAuthorizationOptions::Alert,
            &RcBlock::new(|_, _| {}),
        );
    }
}

/// True when the user turned offveil's notifications off in System Settings.
pub fn blocked() -> bool {
    let Some(center) = center() else { return false };
    let (send, receive) = mpsc::channel();
    center.getNotificationSettingsWithCompletionHandler(&RcBlock::new(
        move |settings: NonNull<UNNotificationSettings>| {
            // SAFETY: the framework passes a live object for the call.
            let status = unsafe { settings.as_ref() }.authorizationStatus();
            let _ = send.send(status == UNAuthorizationStatus::Denied);
        },
    ));
    receive
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or(false)
}
