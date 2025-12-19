from zapv2 import ZAPv2
import os

ZAP_API_KEY = "changeme"
zap = ZAPv2(apikey=ZAP_API_KEY)
print(dir(zap))
try:
    print(f"zap.session: {zap.session}")
except AttributeError:
    print("zap.session does not exist")

# check for hidden attributes
print([a for a in dir(zap) if 'session' in a.lower()])
print([a for a in dir(zap) if 'request' in a.lower()])
