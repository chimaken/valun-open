"""Windows only: make an empty folder a mount point (a reparse point with tag IO_REPARSE_TAG_MOUNT_POINT) whose target
names the volume by its GUID path (\\??\\Volume{GUID}\\...), with no drive letter. libuv's lstat reports such a folder as
a plain folder, which is the W78-RT L1 blind spot of the JavaScript CLI (Python reads the reparse tag). No privilege is
needed: any user may set a mount point on a folder of their own.

Used by python/tests/test_wave78_rt_hardening.py (volume_guid_mount_point) and, as a script, by
js/test/wave78-rt-hardening.test.js: python -I mount_point_helper.py LINK_DIR TARGET_DIR (exit 0 and the substitute name
on standard output, or exit 3 when this platform or volume cannot make one). Remove the mount point with os.rmdir
(fs.rmdirSync), which leaves its target untouched, before removing the folder that holds it."""
import ctypes
import os
import struct
import sys

_GENERIC_WRITE = 0x40000000
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FSCTL_SET_REPARSE_POINT = 0x000900A4
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_BS = chr(92)


def volume_guid_mount_point(link_dir, target_dir):
    """Create link_dir (empty) as a mount point to target_dir through its volume's GUID path; return the substitute name.
    OSError when this is not Windows, or the volume has no GUID path, or the reparse point cannot be set."""
    if os.name != 'nt':
        raise OSError('mount points are a Windows feature')
    import ctypes.wintypes as wt
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.GetVolumeNameForVolumeMountPointW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
    k32.GetVolumeNameForVolumeMountPointW.restype = wt.BOOL
    k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
    k32.CreateFileW.restype = wt.HANDLE
    k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID, wt.DWORD,
                                    ctypes.POINTER(wt.DWORD), wt.LPVOID]
    k32.DeviceIoControl.restype = wt.BOOL
    k32.CloseHandle.argtypes = [wt.HANDLE]
    target = os.path.abspath(target_dir)
    drive, rest = os.path.splitdrive(target)
    if len(drive) != 2 or drive[1] != ':':
        raise OSError('the target is not on a drive letter volume')
    buf = ctypes.create_unicode_buffer(128)
    if not k32.GetVolumeNameForVolumeMountPointW(drive + _BS, buf, 128):
        raise ctypes.WinError(ctypes.get_last_error())
    guid = buf.value                                   # \\?\Volume{...}\
    prefix = _BS + _BS + '?' + _BS + 'Volume{'
    if not guid.startswith(prefix) or not guid.endswith(_BS):
        raise OSError(f'unexpected volume name {guid!r}')
    substitute = _BS + '??' + _BS + guid[4:] + rest.lstrip(_BS)
    os.makedirs(link_dir)
    sub = substitute.encode('utf-16-le')
    data = struct.pack('<HHHH', 0, len(sub), len(sub) + 2, 0) + sub + b'\0\0' + b'\0\0'
    raw_buf = struct.pack('<IHH', _IO_REPARSE_TAG_MOUNT_POINT, len(data), 0) + data
    handle = k32.CreateFileW(link_dir, _GENERIC_WRITE, 0, None, _OPEN_EXISTING,
                             _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT, None)
    if handle in (None, wt.HANDLE(-1).value):
        err = ctypes.get_last_error()
        os.rmdir(link_dir)
        raise ctypes.WinError(err)
    try:
        got = wt.DWORD(0)
        raw = ctypes.create_string_buffer(raw_buf, len(raw_buf))
        if not k32.DeviceIoControl(handle, _FSCTL_SET_REPARSE_POINT, raw, len(raw_buf), None, 0, ctypes.byref(got), None):
            err = ctypes.get_last_error()
            k32.CloseHandle(handle)
            handle = None
            os.rmdir(link_dir)
            raise ctypes.WinError(err)
    finally:
        if handle is not None:
            k32.CloseHandle(handle)
    return substitute


if __name__ == '__main__':
    try:
        print(volume_guid_mount_point(sys.argv[1], sys.argv[2]))
    except OSError as e:
        print(f'no mount point: {e}', file=sys.stderr)
        sys.exit(3)
