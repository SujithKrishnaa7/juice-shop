FROM zaproxy/zap-stable:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
# Install rule add-ons at build time, so scans need no internet
RUN zap.sh -cmd -addonupdate -addoninstall pscanrulesBeta -addoninstall authhelper
