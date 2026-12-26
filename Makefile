include $(THEOS)/makefiles/common.mk

BUNDLE_NAME = PolicyShieldPrefs

PolicyShieldPrefs_FILES = PSHRootListController.m PSHActivityController.m PSHBlocklistUpdater.m
PolicyShieldPrefs_CFLAGS = -fobjc-arc -Wall
PolicyShieldPrefs_FRAMEWORKS = UIKit Foundation
PolicyShieldPrefs_PRIVATE_FRAMEWORKS = Preferences
PolicyShieldPrefs_INSTALL_PATH = /Library/PreferenceBundles
PolicyShieldPrefs_RESOURCE_DIRS = Resources

ifeq ($(ROOTHIDE),1)
PolicyShieldPrefs_CFLAGS += -DPS_ROOTHIDE=1
PolicyShieldPrefs_LDFLAGS += -lroothide
endif

include $(THEOS_MAKE_PATH)/bundle.mk
