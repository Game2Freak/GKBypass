TARGET := iphone:clang:latest:17.4
ARCHS := arm64
INSTALL_TARGET_PROCESSES := companionApp

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = GKAuthDiag
GKAuthDiag_FILES = Tweak.xm
GKAuthDiag_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
GKAuthDiag_FRAMEWORKS = UIKit Foundation AuthenticationServices

include $(THEOS_MAKE_PATH)/tweak.mk
