#import "SHPRootListController.h"

#define ROOTLESS_PREFS_PATH @"/var/jb/var/mobile/Library/Preferences/com.vn.spoofhttpsproxy.plist"
#define DAEMON_LOG_PATH @"/var/jb/var/mobile/Library/Preferences/com.vn.spoofhttpsproxy.log"
#define NOTIFY_RELOAD_PREFS CFSTR("com.vn.spoofhttpsproxy.reload")
#define NOTIFY_REGEN_CA CFSTR("com.vn.spoofhttpsproxy.regenca")

@implementation SHPRootListController

- (NSArray *)specifiers {
    if (!_specifiers) {
        _specifiers = [self loadSpecifiersFromPlistName:@"Root" target:self];
    }
    return _specifiers;
}

- (NSDictionary *)loadPrefs {
    return [NSDictionary dictionaryWithContentsOfFile:ROOTLESS_PREFS_PATH] ?: @{};
}

- (id)readPreferenceValue:(PSSpecifier *)specifier {
    NSDictionary *prefs = [self loadPrefs];
    id val = prefs[specifier.properties[@"key"]];
    return val ?: specifier.properties[@"default"];
}

- (void)setPreferenceValue:(id)value specifier:(PSSpecifier *)specifier {
    NSMutableDictionary *prefs = [[self loadPrefs] mutableCopy];
    NSString *key = specifier.properties[@"key"];
    if (key && value) {
        prefs[key] = value;
        [prefs writeToFile:ROOTLESS_PREFS_PATH atomically:YES];
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), NOTIFY_RELOAD_PREFS, NULL, NULL, YES);
    }
}

- (void)showAlert:(NSString *)title message:(NSString *)msg {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Đóng" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)installCAProfileAction:(PSSpecifier *)specifier {
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), NOTIFY_RELOAD_PREFS, NULL, NULL, YES);
    NSURL *caURL = [NSURL URLWithString:@"http://127.0.0.1:8899/ca"];
    [[UIApplication sharedApplication] openURL:caURL options:@{} completionHandler:^(BOOL success) {
        if (!success) {
            [self showAlert:@"Không mở được Safari"
                    message:@"Hãy mở Safari và truy cập địa chỉ: http://127.0.0.1:8899/ca để tải hồ sơ chứng chỉ Root CA."];
        }
    }];
}

- (void)regenerateCAAction:(PSSpecifier *)specifier {
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), NOTIFY_REGEN_CA, NULL, NULL, YES);
    [self showAlert:@"Đang tạo lại Root CA"
            message:@"Đã gửi lệnh tạo mới chứng chỉ gốc. Sau 2 giây anh bấm 'Tải hồ sơ chứng chỉ Root CA' để cài lại."];
}

- (void)viewProxyLogAction:(PSSpecifier *)specifier {
    NSString *logText = [NSString stringWithContentsOfFile:DAEMON_LOG_PATH encoding:NSUTF8StringEncoding error:nil];
    if (logText.length == 0) {
        logText = @"Chưa có log từ spoofhttpsproxyd.\nHãy kiểm tra xem đã gạt BẬT Proxy HTTPS Rewrite và mở ứng dụng bằng mạng Wi-Fi chưa.";
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Log Proxy Rewrite" message:logText preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Copy Log" style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
        [UIPasteboard generalPasteboard].string = logText;
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Đóng" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)copyProxyLogAction:(PSSpecifier *)specifier {
    NSString *logText = [NSString stringWithContentsOfFile:DAEMON_LOG_PATH encoding:NSUTF8StringEncoding error:nil];
    if (logText.length == 0) {
        [self showAlert:@"Chưa có Log" message:@"Chưa ghi nhận lưu lượng đi qua Proxy."];
        return;
    }
    [UIPasteboard generalPasteboard].string = logText;
    [self showAlert:@"Đã sao chép" message:@"Toàn bộ log Proxy đã được copy vào bộ nhớ tạm."];
}

- (void)clearProxyLogAction:(PSSpecifier *)specifier {
    [[NSFileManager defaultManager] removeItemAtPath:DAEMON_LOG_PATH error:nil];
    [self showAlert:@"Đã xóa Log" message:@"Đã dọn sạch nhật ký Proxy."];
}

@end
