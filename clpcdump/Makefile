TARGET := iphone:clang:latest:15.0
ARCHS = arm64
THEOS_PACKAGE_SCHEME ?= roothide

include $(THEOS)/makefiles/common.mk

TOOL_NAME = clpcdump
clpcdump_FILES = main.c kread.c ioreport.c
clpcdump_CFLAGS = -Wall -Wno-unused-result -O2
clpcdump_FRAMEWORKS = CoreFoundation IOKit
clpcdump_CODESIGN_FLAGS = -Sent.plist
clpcdump_INSTALL_PATH = /usr/bin

include $(THEOS_MAKE_PATH)/tool.mk
