#!/usr/bin/env python3
"""Check the patched XInput enumeration against a stand-in registry.

Applies Wineland's build patch to a copy of the pinned Wine source and compiles
its actual enumeration function, with the two it adds, against controllers
named as winebus.sys, winexinput.sys and ntoskrnl.exe name them. Requires cc
and patch; this does not build a runner, start Wine or open a controller.
"""

import argparse
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output-dir', type=Path, help='retain generated source and executable here')
args = parser.parse_args()
wineland = Path(__file__).resolve().parents[1]
temporary = tempfile.TemporaryDirectory(prefix='wineland-xinput-') if args.output_dir is None else None
root = Path(temporary.name) if temporary else args.output_dir.resolve()
source_path = root / 'source/dlls/xinput1_3/main.c'
source_path.parent.mkdir(parents=True, exist_ok=True)
source_path.write_bytes((wineland / 'wine/dlls/xinput1_3/main.c').read_bytes())
subprocess.run(['patch', '--batch', '--fuzz=0', '-Np1', '-d', str(root / 'source'), '-i',
                str(wineland / 'patches/wine/0002-xinput1_3-number-controllers-by-bus-order.patch')], check=True)
source = source_path.read_text()
helpers = source[source.index('static BOOL registry_key_missing(LONG ret)'):source.index('enum interface_status')]
body = source[source.index('struct controller_interface\n{'):source.index('static void enumerate_controllers(void)')]

CLASS = '{6C53D5FD-6480-440F-B618-476750C5E1A6}'


def fnv1(text):
    value = 2166136261
    for char in text:
        value = ((value * 16777619) & 0xFFFFFFFF) ^ ord(char)
    return value


def controller(vid, pid, index, serial=None, parent=True, linked=True):
    """One controller's registry names, by the id rules of winebus.sys,
    winexinput.sys and ntoskrnl.exe. `index` is its place on the bus; a
    controller named by `serial` has none in its id."""
    bus_instance = serial or f'1&f33442ae&0&{index:x}'
    prefix = fnv1(f'WINEBUS\\VID_{vid}&PID_{pid}\\{bus_instance}')
    parent_id = f'WINEXINPUT\\VID_{vid}&PID_{pid}&XI_00\\2&{prefix:x}&0&{bus_instance}'
    instance = f'HID\\VID_{vid}&PID_{pid}&XI_00\\3&{fnv1(parent_id):x}&0&0000'
    tail = instance.replace('\\', '#') + '#' + CLASS
    return {'name': '##?#' + tail, 'path': '\\\\?\\' + tail, 'instance': instance,
            'parent': parent_id if parent else None, 'index': None if serial or not parent else index,
            'bus': index, 'linked': linked}


# Each scenario: its title, its controllers, and whether the class key must
# list them out of bus order for the scenario to show anything.
scenarios = [
    ('four pads of one id, 045E:028E at bus 0 to 3',
     [controller('045E', '028E', i) for i in range(4)], True),
    ('045E:02A1 at bus 0, then 045E:028E at bus 1 to 3',
     [controller('045E', '02A1', 0)] + [controller('045E', '028E', i) for i in range(1, 4)], True),
    ('2DC8:3106 at bus 0, 054C:0CE6 at bus 1, 045E:028E at bus 2',
     [controller('2DC8', '3106', 0), controller('054C', '0CE6', 1), controller('045E', '028E', 2)], True),
    ('054C:0CE6 named by a serial number, with no index, and 045E:028E at bus 1',
     [controller('054C', '0CE6', 0, serial='a0ab51c3d2e1'), controller('045E', '028E', 1)], True),
    ('045E:028E at bus 1 with no parent recorded, and 054C:0CE6 at bus 0',
     [controller('045E', '028E', 1, parent=False), controller('054C', '0CE6', 0)], False),
    ('six pads of one id at bus 0 to 5, and a seventh whose interface is not linked',
     [controller('045E', '02A1', i) for i in range(6)] + [controller('045E', '02A1', 6, linked=False)], True),
]


def literal(text):
    return 'NULL' if text is None else 'L"' + text.replace('\\', '\\\\') + '"'


records, spans = [], []
for title, entries, reorders in scenarios:
    # RegEnumKeyExW lists a key's subkeys in name order, whatever their case.
    listed = sorted(entries, key=lambda entry: entry['name'].lower())
    linked = [position for position, entry in enumerate(listed) if entry['linked']]
    # The patch reads no index as 0 and keeps the class key's order among equals.
    expected = sorted(linked, key=lambda position: listed[position]['index'] or 0)
    assert (expected != linked) == reorders, title
    spans.append((title, len(records), len(listed), expected))
    for entry in listed:
        records.append('    {%s, %s, %s, %s, %d, %d},' % (
            literal(entry['name']), literal(entry['path']), literal(entry['instance']),
            literal(entry['parent']), entry['bus'], entry['linked']))
data = ['static const struct record records[] =\n{', *records, '};',
        'static const struct scenario scenarios[] =\n{',
        *['    {"%s", %d, %d, %d, {%s}},' % (title, first, count, len(expected), ', '.join(map(str, expected)))
          for title, first, count, expected in spans], '};']

prefix = r'''
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
typedef wchar_t WCHAR;
typedef unsigned char BYTE;
typedef unsigned int DWORD;
typedef int LONG;
typedef int BOOL;
typedef struct key *HKEY;
#define FALSE 0
#define TRUE 1
#define MAX_PATH 260
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define KEY_READ 0x20019
#define RRF_RT_REG_SZ 0x00000002
#define RRF_RT_REG_DWORD 0x00000010
#define ERROR_FILE_NOT_FOUND 2
#define ERROR_PATH_NOT_FOUND 3
#define ERROR_INVALID_DATA 13
#define ERROR_MORE_DATA 234
#define ERROR_NO_MORE_ITEMS 259
#define ERROR_KEY_DELETED 1018
#define ERROR_UNSUPPORTED_TYPE 1630
enum discovery_result { DISCOVERY_COMPLETE, DISCOVERY_PENDING, DISCOVERY_FULL };

struct record
{
    const WCHAR *name, *path, *instance, *parent;
    unsigned int bus;
    BOOL linked;
};
struct scenario
{
    const char *title;
    unsigned int first, count, expected_count, expected[8];
};
'''

registry = r'''
/* The class key lists the scenario's interface keys; each holds its device
 * instance and one reference key, "#", with the link state and the device
 * path; the machine key holds each device's parent property. */
enum key_kind { KEY_CLASS, KEY_INTERFACE, KEY_REFERENCE, KEY_PARENT, KEY_MACHINE };
struct key
{
    enum key_kind kind;
    const struct record *record;
};
static struct key class_key = {KEY_CLASS, NULL}, machine_key = {KEY_MACHINE, NULL};
#define HKEY_LOCAL_MACHINE (&machine_key)
static const struct record *current;
static unsigned int current_count, open_keys;

static LONG open_key(enum key_kind kind, const struct record *record, HKEY *key)
{
    *key = malloc(sizeof(**key));
    assert(*key);
    (*key)->kind = kind;
    (*key)->record = record;
    open_keys++;
    return 0;
}

static LONG RegCloseKey(HKEY key)
{
    assert(key->kind != KEY_CLASS && key->kind != KEY_MACHINE && open_keys);
    open_keys--;
    free(key);
    return 0;
}

static LONG RegEnumKeyExW(HKEY key, DWORD index, WCHAR *name, DWORD *size, void *reserved,
                          void *class, void *class_size, void *time)
{
    const WCHAR *found = NULL;

    assert(!reserved && !class && !class_size && !time);
    if (key->kind == KEY_CLASS && index < current_count) found = current[index].name;
    else if (key->kind == KEY_INTERFACE && !index) found = L"#";
    else assert(key->kind == KEY_CLASS || key->kind == KEY_INTERFACE);
    if (!found) return ERROR_NO_MORE_ITEMS;
    assert(wcslen(found) < *size);
    wcscpy(name, found);
    *size = wcslen(found);
    return 0;
}

static LONG RegOpenKeyExW(HKEY key, const WCHAR *name, DWORD options, DWORD access, HKEY *out)
{
    static const WCHAR enum_key[] = L"System\\CurrentControlSet\\Enum\\";
    static const WCHAR property[] = L"\\Properties\\{4340a6c5-93fa-4706-972c-7b648008a5a7}\\0008";
    size_t len, enum_len = ARRAY_SIZE(enum_key) - 1, property_len = ARRAY_SIZE(property) - 1;
    unsigned int i;

    assert(!options && access == KEY_READ);
    if (key->kind == KEY_CLASS)
    {
        for (i = 0; i < current_count; ++i)
            if (!wcscmp(current[i].name, name)) return open_key(KEY_INTERFACE, current + i, out);
        return ERROR_FILE_NOT_FOUND;
    }
    if (key->kind == KEY_INTERFACE)
    {
        assert(!wcscmp(name, L"#"));
        return open_key(KEY_REFERENCE, key->record, out);
    }
    assert(key->kind == KEY_MACHINE);
    len = wcslen(name);
    assert(len > enum_len + property_len && !wcsncasecmp(name, enum_key, enum_len) &&
           !wcscasecmp(name + len - property_len, property));
    len -= enum_len + property_len;
    for (i = 0; i < current_count; ++i)
        if (wcslen(current[i].instance) == len && !wcsncasecmp(current[i].instance, name + enum_len, len))
            return current[i].parent ? open_key(KEY_PARENT, current + i, out) : ERROR_FILE_NOT_FOUND;
    assert(!"a device the class key does not list");
    return ERROR_FILE_NOT_FOUND;
}

static LONG copy_string(const WCHAR *value, void *data, DWORD *size)
{
    DWORD needed = (wcslen(value) + 1) * sizeof(WCHAR);

    if (data && needed > *size) return ERROR_MORE_DATA;
    if (data) memcpy(data, value, needed);
    *size = needed;
    return 0;
}

static LONG RegGetValueW(HKEY key, const WCHAR *subkey, const WCHAR *value, DWORD flags, DWORD *type,
                         void *data, DWORD *size)
{
    DWORD linked;

    assert(value && !type);
    /* kernelbase refuses a device property's value type, whichever types the
     * caller asks for, so the parent cannot be read this way. */
    if (key->kind == KEY_PARENT || key->kind == KEY_MACHINE) return ERROR_UNSUPPORTED_TYPE;
    if (key->kind == KEY_INTERFACE)
    {
        assert(!subkey && !wcscmp(value, L"DeviceInstance") && flags == RRF_RT_REG_SZ);
        return copy_string(key->record->instance, data, size);
    }
    assert(key->kind == KEY_REFERENCE);
    if (subkey)
    {
        assert(!wcscmp(subkey, L"Control") && !wcscmp(value, L"Linked") && flags == RRF_RT_REG_DWORD);
        assert(*size == sizeof(linked));
        linked = key->record->linked;
        memcpy(data, &linked, sizeof(linked));
        return 0;
    }
    assert(!wcscmp(value, L"SymbolicLink") && flags == RRF_RT_REG_SZ);
    return copy_string(key->record->path, data, size);
}

/* The property as the registry holds it: under its own type, and here with
 * no terminator, which a reader must not count on. */
static LONG RegQueryValueExW(HKEY key, const WCHAR *value, DWORD *reserved, DWORD *type, BYTE *data, DWORD *size)
{
    DWORD needed;

    assert(key->kind == KEY_PARENT && !value && !reserved);
    needed = wcslen(key->record->parent) * sizeof(WCHAR);
    if (type) *type = 0xffff0012;
    if (needed > *size) return ERROR_MORE_DATA;
    memcpy(data, key->record->parent, needed);
    *size = needed;
    return 0;
}

static WCHAR *lstrcpynW(WCHAR *dst, const WCHAR *src, int count)
{
    assert(count > 0);
    wcsncpy(dst, src, count - 1);
    dst[count - 1] = 0;
    return dst;
}

/* msvcrt's wide printf reads %s as a wide string; glibc's needs %ls. */
static int msvcrt_swprintf(WCHAR *buffer, size_t count, const WCHAR *format, ...)
{
    WCHAR converted[256], *out = converted;
    va_list args;
    int ret;

    assert(wcslen(format) * 2 < ARRAY_SIZE(converted));
    for (; *format; format++)
    {
        *out++ = *format;
        if (format[0] == '%' && format[1] == 's') *out++ = 'l';
    }
    *out = 0;
    va_start(args, format);
    ret = vswprintf(buffer, count, converted, args);
    va_end(args);
    return ret;
}

/* What the enumeration does with each interface, in the order it does it. */
static const struct record *added[8];
static unsigned int added_count, paths_set;

static const struct record *record_at(const WCHAR *path)
{
    unsigned int i;

    for (i = 0; i < current_count; ++i)
        if (!wcscmp(current[i].path, path)) return current + i;
    assert(!"a path the class key does not hold");
    return NULL;
}

static enum discovery_result try_add_device(const WCHAR *path)
{
    const struct record *record = record_at(path);
    unsigned int i;

    assert(record->linked && added_count < ARRAY_SIZE(added));
    for (i = 0; i < added_count; ++i) assert(added[i] != record);
    added[added_count++] = record;
    return DISCOVERY_COMPLETE;
}

static BOOL set_pending_controller(const WCHAR *path, BOOL pending)
{
    assert(added_count && added[added_count - 1] == record_at(path) && !pending);
    return TRUE;
}

static void set_controller_interface_path(const WCHAR *path, const WCHAR *interface_path)
{
    const struct record *record = record_at(path);
    size_t len = wcslen(record->name);

    assert(added_count && added[added_count - 1] == record);
    assert(!wcsncmp(interface_path, record->name, len) && !wcscmp(interface_path + len, L"\\#"));
    paths_set++;
}

static unsigned int allocation_calls, fail_allocation, live_allocations;

static void *checked_realloc(void *ptr, size_t size)
{
    /* From the failing call on, every call fails. */
    if (fail_allocation && ++allocation_calls >= fail_allocation) return NULL;
    if (!ptr) live_allocations++;
    return realloc(ptr, size);
}

static void checked_free(void *ptr)
{
    if (ptr) live_allocations--;
    free(ptr);
}

#define swprintf msvcrt_swprintf
#define realloc checked_realloc
#define free checked_free
'''

suffix = r'''
#undef free
#undef realloc

static BOOL run(const struct scenario *scenario, unsigned int fail)
{
    BOOL complete;

    current = records + scenario->first;
    current_count = scenario->count;
    added_count = paths_set = allocation_calls = 0;
    fail_allocation = fail;
    complete = enumerate_controller_interfaces(&class_key);
    assert(!open_keys && !live_allocations && paths_set == added_count);
    return complete;
}

static void print_order(const char *label, const struct record **order, unsigned int count)
{
    unsigned int i;

    printf("  %s", label);
    for (i = 0; i < count; ++i) printf(" %u", order[i]->bus);
    printf("\n");
}

int main(void)
{
    const struct record *listed[8];
    unsigned int s, i, count;
    BOOL complete;

    for (s = 0; s < ARRAY_SIZE(scenarios); ++s)
    {
        const struct scenario *scenario = scenarios + s;

        for (i = count = 0; i < scenario->count; ++i)
            if (records[scenario->first + i].linked) listed[count++] = records + scenario->first + i;
        printf("%s\n", scenario->title);
        print_order("class key order, by place on the bus:", listed, count);

        complete = run(scenario, 0);
        assert(complete);
        print_order("order added, by place on the bus:    ", added, added_count);
        assert(added_count == scenario->expected_count);
        for (i = 0; i < added_count; ++i) assert(added[i] == records + scenario->first + scenario->expected[i]);

        /* With no memory for the list nothing is added; with none for its
         * growth the first four are, in order. Either way the refresh is
         * reported incomplete, to be run again. */
        complete = run(scenario, 1);
        assert(!complete && !added_count);
        if (count > 4)
        {
            complete = run(scenario, 2);
            assert(!complete && added_count == 4);
            for (i = 1; i < added_count; ++i) assert(added[i - 1]->bus < added[i]->bus);
        }
    }
    puts("PASS: controllers of one id, of several ids, named by serial number, with no parent recorded and "
         "with an unlinked interface are added in bus order; a parent's value type RegGetValueW refuses is read; "
         "allocation failures leave the refresh incomplete; no key or allocation leaks");
    return 0;
}
'''

harness = root / 'order_harness.c'
harness.write_text(prefix + '\n'.join(data) + '\n' + registry + helpers + body + suffix)
subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-g',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=undefined',
                str(harness), '-o', str(root / 'order_harness')], check=True)
subprocess.run([str(root / 'order_harness')], check=True)
