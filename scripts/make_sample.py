"""Create a harmless synthetic APK-like ZIP for UI/API demonstrations."""
import zipfile
from pathlib import Path
from io import BytesIO

out=Path("data/samples/synthetic-demo.apk")
out.parent.mkdir(parents=True,exist_ok=True)
manifest=b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.synthetic"><uses-permission android:name="android.permission.CAMERA"/><uses-permission android:name="android.permission.SEND_SMS"/></manifest>'
with zipfile.ZipFile(out,"w") as z:
    z.writestr("AndroidManifest.xml",manifest)
    z.writestr("classes.dex",b"synthetic demo marker android.permission.SEND_SMS")
print(f"Created {out} (synthetic ZIP fixture; not installable Android software).")
