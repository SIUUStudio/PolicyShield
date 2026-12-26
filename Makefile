# Default: rootless, iOS 15+. ROOTFUL=1: rootful, iOS 13+.
# Rootful needs the old arm64e ABI: build it with the Linux toolchain or Xcode 11.7.
ARCHS = arm64 arm64e
# Preferences.framework is private: build with an SDK from github.com/theos/sdks.
# ROOTHIDE=1: RootHide, iOS 15+. Needs the github.com/roothide/theos fork.
ifeq ($(ROOTHIDE),1)
THEOS_PACKAGE_SCHEME = roothide
TARGET = iphone:clang:16.5:15.0
else ifeq ($(ROOTFUL),1)
TARGET = iphone:clang:16.5:13.0
else
THEOS_PACKAGE_SCHEME = rootless
TARGET = iphone:clang:16.5:15.0
endif
INSTALL_TARGET_PROCESSES = Preferences MobileSafari MobileMail MobileSMS

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = PolicyShield PolicyShieldClipboard PolicyShieldShields

PolicyShield_FILES = PolicyManager.m EventLogger.m Blocklist.m WebKitHooks.xm NotificationHooks.xm DecoyHooks.xm
PolicyShield_CFLAGS = -fobjc-arc -Wall
PolicyShield_FRAMEWORKS = UIKit Foundation WebKit UserNotifications

PolicyShieldClipboard_FILES = PolicyManager.m EventLogger.m ClipboardHooks.xm
# Rename the shared classes so Safari, which loads both dylibs, has no duplicates.
PolicyShieldClipboard_CFLAGS = -fobjc-arc -Wall -DPSPolicy=PSClipPolicy -DPSEventLog=PSClipEventLog -DPSPolicyDidChangeNotification=PSClipPolicyDidChangeNotification
PolicyShieldClipboard_FRAMEWORKS = UIKit Foundation QuartzCore

PolicyShieldShields_FILES = PolicyManager.m EventLogger.m Blocklist.m NetworkHooks.xm MessageHooks.xm MediaHooks.xm
# Safari loads all three dylibs, so each needs its own class names.
PolicyShieldShields_CFLAGS = -fobjc-arc -Wall -DPSPolicy=PSShieldPolicy -DPSEventLog=PSShieldEventLog -DPSPolicyDidChangeNotification=PSShieldPolicyDidChangeNotification -DPSBlocklist=PSShieldBlocklist
PolicyShieldShields_FRAMEWORKS = UIKit Foundation WebKit LinkPresentation ImageIO MobileCoreServices

ifeq ($(ROOTHIDE),1)
PolicyShield_CFLAGS += -DPS_ROOTHIDE=1
PolicyShield_LDFLAGS += -lroothide
PolicyShieldClipboard_CFLAGS += -DPS_ROOTHIDE=1
PolicyShieldClipboard_LDFLAGS += -lroothide
PolicyShieldShields_CFLAGS += -DPS_ROOTHIDE=1
PolicyShieldShields_LDFLAGS += -lroothide
endif

include $(THEOS_MAKE_PATH)/tweak.mk

SUBPROJECTS += PolicyShieldPrefs
include $(THEOS_MAKE_PATH)/aggregate.mk

before-package::
	$(ECHO_NOTHING)chmod 0755 $(THEOS_STAGING_DIR)/DEBIAN/postinst$(ECHO_END)
