"""
Fake Linux filesystem shown after a simulated SSH login.
"""

FAKE_FILES = {

    "/": [

        "bin",

        "etc",

        "home",

        "var",

        "tmp",

        "opt"

    ],

    "/home": [

        "admin",

        "ubuntu"

    ],

    "/etc": [

        "passwd",

        "shadow",

        "hosts"

    ],

    "/var/log": [

        "auth.log",

        "syslog"

    ]

}


def list_directory(path):

    return FAKE_FILES.get(path, [])


def path_exists(path):

    return path in FAKE_FILES