#!/bin/sh
# Cargo target runner for the address-sanitizer CI job: run one test
# executable with the Mesa GPU drivers kept loaded for its whole life.
#
# The GPU tests (Vulkan through lavapipe, EGL through llvmpipe) load a driver,
# use it, and release it, after which the driver is unloaded. LeakSanitizer
# then reports allocations made by driver code during its one-time set-up,
# from a module that is no longer loaded: whatever held those pointers was
# unmapped with it, so they look unreachable. That is one report per load,
# and none of it is OpenStream's memory. Preloading the drivers keeps them
# mapped, so those allocations stay reachable. Anything still unreachable is
# still reported, and now names the module it came from.
#
# This is a target runner, so it wraps test executables only. It never
# touches rustc or build scripts, which must not have the driver's copy of
# LLVM forced into them.
set -eu

# Only the crates whose tests load a GPU driver. Preloading into every
# executable gives each new thread the drivers' thread-local storage, which
# the sanitizer then quarantines, and the lowlat-net churn test measures
# exactly that growth.
case "$1" in
    */build/lowlat-capture/*|*/build/lowlat-encode/*|*/build/lowlat-host/*|*/build/openstream-desktop-client/*) ;;
    *) exec "$@" ;;
esac

preload=""
for library in \
    /usr/lib/x86_64-linux-gnu/libvulkan_lvp.so \
    /usr/lib/x86_64-linux-gnu/libEGL_mesa.so.0
do
    if [ -e "$library" ]; then
        preload="${preload:+$preload:}$library"
    fi
done
if [ -n "$preload" ]; then
    LD_PRELOAD="${LD_PRELOAD:+$LD_PRELOAD:}$preload"
    export LD_PRELOAD
fi
exec "$@"
