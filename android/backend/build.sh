#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p ../build/android-native
# Keep this standalone GPL component separate from the existing Windows PE engine.
g++ -std=c++20 -O2 -Wall -Wextra -Werror -fno-rtti -Ivendor/myvmp/include -Ibackend \
  backend/main.cpp $(find vendor/myvmp/src -name '*.cpp' -print) \
  -o ../build/android-native/catprotect-arm64
