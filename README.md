# MediaTek UFS RPMB Key Extractor

Verified on OPPO Find X10 Pro Max (PMX110).

## Build

```sh
make -C /lib/modules/$(uname -r)/build M="$PWD" modules
```

Edit `extra_symbols.symvers` to support your device CRCs.

## Execute

```sh
adb push ffa_v10_frag_oob.ko /data/local/tmp/

adb shell "su -c 'insmod /data/local/tmp/ffa_v10_frag_oob.ko'"
adb shell "su -c 'dmesg | grep -F ffa_frag_poc:'"
```

## Disclaimer / 免责声明

This repository and the code provided herein are strictly for **educational, academic, and authorized security research purposes only**. 
Do not use this tool on any device or system without explicit permission from the owner. The author assumes no liability and is not responsible for any misuse, damage, or illegal activities caused by this program.

本项目及所含代码仅供**教育、学术交流及获得明确授权的安全研究**使用。严禁在未获授权的设备或系统上使用本工具，作者不对任何因滥用本项目而导致的设备损坏、数据丢失或违法行为承担责任。
