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
