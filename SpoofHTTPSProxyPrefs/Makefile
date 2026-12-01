TARGET := iphone:clang:16.5:15.0
ARCHS := arm64 arm64e
THEOS_PACKAGE_SCHEME := rootless

include $(THEOS)/makefiles/common.mk

BUNDLE_NAME = SpoofHTTPSProxyPrefs

SpoofHTTPSProxyPrefs_FILES = SHPRootListController.m
SpoofHTTPSProxyPrefs_FRAMEWORKS = UIKit Foundation
SpoofHTTPSProxyPrefs_PRIVATE_FRAMEWORKS = Preferences
SpoofHTTPSProxyPrefs_INSTALL_PATH = /Library/PreferenceBundles
SpoofHTTPSProxyPrefs_CFLAGS = -fobjc-arc -Wno-deprecated-declarations

include $(THEOS_MAKE_PATH)/bundle.mk

internal-stage:: ; mkdir -p $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences && cp entry.plist $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/SpoofHTTPSProxyPrefs.plist
