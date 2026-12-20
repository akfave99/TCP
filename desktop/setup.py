import os

from setuptools import setup

setup(
    name="TCP",
    version="0.1.8",
    app=["TCP.py"],
    data_files=[("desktop_source", ["app.py", "call_tools.py", "data.py", "meeting_records.py", "notifications.py", "traffic.py", "explanation.py", "webrtc_stats.py"]), ("tcp_source", ["../tcp"]), ("assets/public", ["../assets/public/tcp-icon.png", "../assets/public/tcp-icon-128.png"]), ("ThirdPartyLicenses", ["../LICENSE", "../THIRD_PARTY_NOTICES.md", "../third_party"]), ("ThirdPartyLicenses/tools", ["../tools/sign_resources.py"]), ("scripts", ["../scripts/_correlate_common.py", "../scripts/snitch_helper.py",
                            "../scripts/shark_helper.py", "../scripts/mic_helper.py"]),
                ("ThirdPartyLicenses/docs", ["../docs/QT_REVIEW.md"])],
    options={"py2app": {
        "iconfile": "../assets/public/TCP.icns",
        "no_strip": True,
        "includes": ["PySide6.QtCore", "PySide6.QtGui", "PySide6.QtWidgets", "rumps", "Security", "UserNotifications", "sqlcipher3.dbapi2", "zoneinfo", "_zoneinfo"],
        "packages": ["tcp", "sqlcipher3", "click", "httpx", "httpcore", "anyio", "certifi", "idna", "h11", "openpyxl", "et_xmlfile", "psutil"],
        "plist": {"CFBundleIdentifier": "com.akfave99.tcp.desktop",
                  "CFBundleName": "TCP", "CFBundleShortVersionString": "0.1.8", "CFBundleVersion": "0.1.8",
                  "TCPSigningTeamIdentifier": os.environ.get("TCP_SIGN_TEAM_ID", ""),
                  "LSMinimumSystemVersion": "26.0",
                  "LSUIElement": True},
    }},
    setup_requires=["py2app"],
)
