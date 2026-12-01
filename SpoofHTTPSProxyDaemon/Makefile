TARGET := iphone:clang:16.5:15.0
ARCHS := arm64 arm64e
THEOS_PACKAGE_SCHEME := rootless

include $(THEOS)/makefiles/common.mk

TOOL_NAME = spoofhttpsproxyd

spoofhttpsproxyd_FILES = main.m
spoofhttpsproxyd_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
spoofhttpsproxyd_FRAMEWORKS = Foundation Security SystemConfiguration CFNetwork
spoofhttpsproxyd_CODESIGN_FLAGS = -Sentitlements.plist
spoofhttpsproxyd_INSTALL_PATH = /usr/bin

include $(THEOS_MAKE_PATH)/tool.mk
