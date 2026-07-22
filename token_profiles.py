"""
token_profiles.py

Known PKCS#11 middleware library locations for common DSC (Digital
Signature Certificate) USB tokens used in Indian government / PSU offices.

These paths are typical DEFAULT install locations. They can vary by
vendor version and by 32-bit vs 64-bit Python. If none of these match,
ask your token vendor / IT admin for the exact ".dll" (Windows) or
".so" (Linux) path — it is installed along with the token driver
software, NOT something you download separately.

The GUI also lets the user manually browse to the file, so this list
is just a convenience shortcut, not a requirement.
"""

import platform

WINDOWS_PROFILES = {
    "ePass2003 / ProxKey (Watchdata)": r"C:\Windows\System32\eps2003csp11.dll",
    "Aladdin eToken (SafeNet)": r"C:\Windows\System32\eTPKCS11.dll",
    "SafeNet Authentication Client": r"C:\Windows\System32\SoftHSM2\safenet.dll",
    "Trust Key": r"C:\Windows\System32\TrustKeyGSP11.dll",
    "Gemalto / Thales": r"C:\Windows\System32\gclib.dll",
}

LINUX_PROFILES = {
    "ePass2003 / ProxKey (Watchdata)": "/usr/lib/libwdpkcs.so",
    "SafeNet Authentication Client": "/usr/lib/libeToken.so",
    "OpenSC generic (many tokens)": "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
}


def get_profiles():
    """Return the vendor-name -> library-path dict relevant to this OS."""
    if platform.system() == "Windows":
        return WINDOWS_PROFILES
    return LINUX_PROFILES
