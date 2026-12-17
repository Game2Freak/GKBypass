TARGET := iphone:clang:latest:17.4
ARCHS := arm64
INSTALL_TARGET_PROCESSES := companionApp

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = GKBypass
GKBypass_FILES = Tweak.xm
GKBypass_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
GKBypass_FRAMEWORKS = UIKit Foundation AuthenticationServices

include $(THEOS_MAKE_PATH)/tweak.mk
