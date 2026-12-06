"""Portable defaults for optional Android/Java/LLVM tools.

SPDX-License-Identifier: GPL-3.0-only
"""
import os
from pathlib import Path
import shutil

def sdk_default():
    value=os.environ.get('ANDROID_SDK_ROOT') or os.environ.get('ANDROID_HOME')
    return Path(value).expanduser() if value else None

def java_home_default():
    value=os.environ.get('JAVA_HOME')
    if value:return Path(value).expanduser()
    executable=shutil.which('javac')
    return Path(executable).resolve().parent.parent if executable else None

def llvm_default():
    value=os.environ.get('LLVM_BIN')
    if value:return Path(value).expanduser()
    executable=shutil.which('clang')
    return Path(executable).resolve().parent if executable else None

def adb_default():
    sdk=sdk_default()
    if sdk:return sdk/'platform-tools'/('adb.exe' if os.name=='nt' else 'adb')
    return Path(shutil.which('adb') or ('adb.exe' if os.name=='nt' else 'adb'))
