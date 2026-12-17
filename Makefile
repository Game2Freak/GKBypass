
ARCHS = arm64 arm64e
TARGET = iphone:clang:latest:14.0

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = GKBypass

GKBypass_FILES = Tweak.xm
GKBypass_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
GKBypass_FRAMEWORKS = Foundation UIKit AuthenticationServices
GKBypass_LOGOS_DEFAULT_GENERATOR = internal
GKBypass_LDFLAGS = -undefined dynamic_lookup

include $(THEOS_MAKE_PATH)/tweak.mk
