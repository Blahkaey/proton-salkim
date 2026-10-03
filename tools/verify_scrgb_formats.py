#!/usr/bin/env python3
"""Check the patched Wine enumeration functions against a stub Vulkan host.

Applies Wineland's build patch to a copy of the pinned Wine source and compiles
its actual query functions. Requires cc, Vulkan development headers and patch;
this does not build a runner or exercise Wayland presentation.
"""

import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output-dir', type=Path, help='retain generated source and executable here')
args = parser.parse_args()
wineland = Path(__file__).resolve().parents[1]
temporary = tempfile.TemporaryDirectory(prefix='wineland-scrgb-') if args.output_dir is None else None
root = Path(temporary.name) if temporary else args.output_dir.resolve()
source_path = root / 'source/dlls/win32u/vulkan.c'
source_path.parent.mkdir(parents=True, exist_ok=True)
source_path.write_bytes((wineland / 'wine/dlls/win32u/vulkan.c').read_bytes())
subprocess.run(['patch', '--batch', '--fuzz=0', '-Np1', '-d', str(root / 'source'), '-i',
                str(wineland / 'patches/wine/0001-win32u-expose-mapped-scrgb-surface-formats.patch')], check=True)
source = source_path.read_text()
body = source[source.index('static VkResult get_mapped_surface_formats('):source.index('static VkResult win32u_vkGetPhysicalDeviceSurfacePresentModes2EXT(')]
prefix = r'''
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>
typedef unsigned int UINT;
typedef int BOOL;
#define FALSE 0
#define TRUE 1
#define min(a,b) ((a)<(b)?(a):(b))
#define max(a,b) ((a)>(b)?(a):(b))
#define FIXME(...) ((void)0)
struct vulkan_instance {
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR p_vkGetPhysicalDeviceSurfaceFormatsKHR;
    PFN_vkGetPhysicalDeviceSurfaceFormats2KHR p_vkGetPhysicalDeviceSurfaceFormats2KHR;
};
struct vulkan_physical_device {
    struct vulkan_instance *instance;
    struct { VkPhysicalDevice physical_device; } host;
};
struct client_surface { int unused; };
struct surface { pthread_mutex_t host_lock; struct client_surface *client; };
static struct surface surface = { .host_lock = PTHREAD_MUTEX_INITIALIZER };
static struct vulkan_instance instance;
static struct vulkan_physical_device physical = { .instance = &instance };
static VkSurfaceFormatKHR native_formats[16];
static uint32_t native_count, host_calls, fail_call, allocation_calls, fail_allocation;
static uint32_t allocations_live;
static VkResult host_error;
static BOOL ready, grow_on_fetch;
static void *expected_input_next;
static struct vulkan_physical_device *vulkan_physical_device_from_handle(VkPhysicalDevice handle)
{ return &physical; }
static struct surface *surface_from_handle(VkSurfaceKHR handle) { return &surface; }
static VkSurfaceKHR surface_host_handle(struct surface *s) { return (VkSurfaceKHR)1; }
static BOOL has_non_fullscreen_surface_info(const void *p) { return p != NULL; }
static void *find_vk_struct(void *p, VkStructureType type)
{
    VkBaseOutStructure *s;
    for (s = p; s; s = s->pNext) if (s->sType == type) return s;
    return NULL;
}
static VkColorSpaceKHR map_colorspace(VkColorSpaceKHR c, struct client_surface *client)
{ return ready ? VK_COLOR_SPACE_PASS_THROUGH_EXT : c; }
static const struct {
    VkColorSpaceKHR (*p_vulkan_map_colorspace)(VkColorSpaceKHR, struct client_surface *);
} driver = { map_colorspace }, *driver_funcs = &driver;
static void *checked_calloc(size_t n, size_t size)
{
    if (++allocation_calls == fail_allocation) return NULL;
    void *p = calloc(n, size);
    if (p) allocations_live++;
    return p;
}
static void checked_free(void *p)
{
    if (p) { assert(allocations_live); allocations_live--; }
    free(p);
}
static VkResult host_query(VkPhysicalDevice p, VkSurfaceKHR s, uint32_t *count, VkSurfaceFormatKHR *out)
{
    uint32_t i, written;
    if (++host_calls == fail_call) return host_error;
    if (!out) { *count = native_count; return VK_SUCCESS; }
    if (grow_on_fetch) { grow_on_fetch = FALSE; native_formats[native_count++] = native_formats[0]; }
    written = min(*count, native_count);
    for (i = 0; i < written; i++) out[i] = native_formats[i];
    *count = written;
    return written < native_count ? VK_INCOMPLETE : VK_SUCCESS;
}
static VkResult host_query2(VkPhysicalDevice p, const VkPhysicalDeviceSurfaceInfo2KHR *info,
                           uint32_t *count, VkSurfaceFormat2KHR *out)
{
    VkSurfaceFormatKHR pairs[16];
    uint32_t capacity = *count, i;
    VkResult res;
    assert(info->surface == (VkSurfaceKHR)1);
    assert(info->pNext == expected_input_next);
    res = host_query(p, info->surface, count, out ? pairs : NULL);
    if (!out || (res != VK_SUCCESS && res != VK_INCOMPLETE)) return res;
    assert(*count <= capacity);
    for (i = 0; i < *count; i++) {
        VkImageCompressionPropertiesEXT *compression = find_vk_struct(out[i].pNext, VK_STRUCTURE_TYPE_IMAGE_COMPRESSION_PROPERTIES_EXT);
        assert(out[i].sType == VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR);
        out[i].surfaceFormat = pairs[i];
        if (compression) {
            compression->imageCompressionFlags = VK_IMAGE_COMPRESSION_FIXED_RATE_EXPLICIT_EXT;
            compression->imageCompressionFixedRateFlags = (VkImageCompressionFixedRateFlagsEXT)pairs[i].format;
        }
    }
    return res;
}
#define calloc checked_calloc
#define free checked_free
'''
suffix = r'''
#undef calloc
#undef free
static void reset(void)
{
    assert(allocations_live == 0);
    native_count = 3;
    native_formats[0] = (VkSurfaceFormatKHR){VK_FORMAT_R16G16B16A16_SFLOAT, VK_COLOR_SPACE_SRGB_NONLINEAR_KHR};
    native_formats[1] = (VkSurfaceFormatKHR){VK_FORMAT_R16G16B16A16_SFLOAT, VK_COLOR_SPACE_PASS_THROUGH_EXT};
    native_formats[2] = (VkSurfaceFormatKHR){VK_FORMAT_B8G8R8A8_UNORM, VK_COLOR_SPACE_PASS_THROUGH_EXT};
    instance.p_vkGetPhysicalDeviceSurfaceFormatsKHR = host_query;
    instance.p_vkGetPhysicalDeviceSurfaceFormats2KHR = host_query2;
    ready = TRUE;
    host_calls = fail_call = allocation_calls = fail_allocation = 0;
    grow_on_fetch = FALSE;
    expected_input_next = NULL;
    host_error = VK_ERROR_SURFACE_LOST_KHR;
}
static VkResult query(BOOL api2, uint32_t *count, VkSurfaceFormatKHR *out, BOOL compression)
{
    VkSurfaceFormat2KHR formats2[16];
    VkImageCompressionPropertiesEXT props[16];
    VkPhysicalDeviceSurfaceInfo2KHR info = { .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR,
                                           .surface = (VkSurfaceKHR)9, .pNext = expected_input_next };
    uint32_t i, capacity = *count;
    VkResult res;
    if (!api2) return win32u_vkGetPhysicalDeviceSurfaceFormatsKHR(NULL, (VkSurfaceKHR)9, count, out);
    for (i = 0; out && i < capacity; i++) {
        props[i] = (VkImageCompressionPropertiesEXT){.sType = VK_STRUCTURE_TYPE_IMAGE_COMPRESSION_PROPERTIES_EXT};
        formats2[i] = (VkSurfaceFormat2KHR){.sType = VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR,
                                          .pNext = compression ? &props[i] : NULL};
    }
    res = win32u_vkGetPhysicalDeviceSurfaceFormats2KHR(NULL, &info, count, out ? formats2 : NULL);
    if (out && (res == VK_SUCCESS || res == VK_INCOMPLETE)) for (i = 0; i < *count; i++) {
        assert(formats2[i].sType == VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR);
        assert(formats2[i].pNext == (compression ? &props[i] : NULL));
        out[i] = formats2[i].surfaceFormat;
        if (compression) {
            assert(props[i].sType == VK_STRUCTURE_TYPE_IMAGE_COMPRESSION_PROPERTIES_EXT);
            assert(props[i].pNext == NULL);
            assert(props[i].imageCompressionFlags == VK_IMAGE_COMPRESSION_FIXED_RATE_EXPLICIT_EXT);
            assert(props[i].imageCompressionFixedRateFlags == (VkImageCompressionFixedRateFlagsEXT)out[i].format);
        }
    }
    return res;
}
static void check_api(BOOL api2)
{
    VkSurfaceFormatKHR out[16];
    uint32_t count, capacity, allocation;
    for (capacity = 0; capacity <= 7; capacity++) {
        reset(); count = 999;
        assert(query(api2, &count, NULL, FALSE) == VK_SUCCESS && count == 5);
        count = capacity;
        assert(query(api2, &count, out, api2) == (capacity < 5 ? VK_INCOMPLETE : VK_SUCCESS));
        assert(count == min(capacity, 5));
        for (uint32_t i = 0; i < min(count, 3); i++) assert(!memcmp(&out[i], &native_formats[i], sizeof(out[i])));
        if (count > 3) assert(out[3].format == VK_FORMAT_R16G16B16A16_SFLOAT && out[3].colorSpace == VK_COLOR_SPACE_EXTENDED_SRGB_LINEAR_EXT);
        if (count > 4) assert(out[4].format == VK_FORMAT_B8G8R8A8_UNORM && out[4].colorSpace == VK_COLOR_SPACE_EXTENDED_SRGB_LINEAR_EXT);
    }
    reset(); ready = FALSE; count = 16;
    assert(query(api2, &count, out, api2) == VK_SUCCESS && count == 3 && allocation_calls == 0);
    reset(); native_formats[native_count++] = (VkSurfaceFormatKHR){VK_FORMAT_R16G16B16A16_SFLOAT, VK_COLOR_SPACE_EXTENDED_SRGB_LINEAR_EXT}; count = 16;
    assert(query(api2, &count, out, api2) == VK_SUCCESS && count == 5);
    reset(); native_count = 1; native_formats[0] = (VkSurfaceFormatKHR){VK_FORMAT_UNDEFINED, VK_COLOR_SPACE_PASS_THROUGH_EXT}; count = 16;
    assert(query(api2, &count, out, api2) == VK_SUCCESS && count == 1);
    reset(); native_count = 0; count = 16;
    assert(query(api2, &count, out, api2) == VK_SUCCESS && count == 0);
    reset(); native_count = 1; count = 16;
    assert(query(api2, &count, out, api2) == VK_SUCCESS && count == 1);
    reset(); native_formats[native_count++] = native_formats[1]; count = 16;
    assert(query(api2, &count, out, api2) == VK_SUCCESS && count == 6);
    for (uint32_t call = 1; call <= 2; call++) {
        reset(); fail_call = call; count = 16;
        assert(query(api2, &count, out, api2) == VK_ERROR_SURFACE_LOST_KHR && count == 16);
    }
    for (allocation = 1; allocation <= 2; allocation++) {
        reset(); fail_allocation = allocation; count = 16;
        assert(query(api2, &count, out, api2) == VK_ERROR_OUT_OF_HOST_MEMORY && count == 16);
    }
    reset(); grow_on_fetch = TRUE; count = 16;
    assert(query(api2, &count, out, api2) == VK_INCOMPLETE && count == 5);
    reset(); native_count = UINT32_MAX; count = 16;
    assert(query(api2, &count, out, FALSE) == VK_ERROR_OUT_OF_HOST_MEMORY && count == 16);
}
int main(void)
{
    VkSurfaceFormatKHR out[16];
    uint32_t count;
    check_api(FALSE);
    check_api(TRUE);
    reset(); instance.p_vkGetPhysicalDeviceSurfaceFormats2KHR = NULL; count = 0;
    assert(query(TRUE, &count, NULL, FALSE) == VK_SUCCESS && count == 5);
    for (uint32_t capacity = 0; capacity <= 6; capacity++) {
        reset(); instance.p_vkGetPhysicalDeviceSurfaceFormats2KHR = NULL; count = capacity;
        assert(query(TRUE, &count, out, FALSE) == (capacity < 5 ? VK_INCOMPLETE : VK_SUCCESS));
        assert(count == min(capacity, 5));
    }
    reset(); expected_input_next = &count; count = 16;
    assert(query(TRUE, &count, out, TRUE) == VK_SUCCESS && count == 5);
    assert(allocations_live == 0);
    puts("PASS: KHR/KHR2 enumeration, passthrough retention, capability gate, native deduplication, zero/truncated/full capacity, compression pNext, input pNext, host errors, allocation failures, changing lists and KHR2 fallback");
    return 0;
}
'''
(root / 'formats_harness.c').write_text(prefix + body + suffix)
subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-g',
                '-fsanitize=address,undefined', '-pthread', str(root / 'formats_harness.c'),
                '-o', str(root / 'formats_harness')], check=True)
subprocess.run([str(root / 'formats_harness')], check=True)
print('source SHA-256:', hashlib.sha256(source_path.read_bytes()).hexdigest())
if temporary:
    temporary.cleanup()
