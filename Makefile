.PHONY: windows clean upx
windows: beacon.c
	x86_64-w64-mingw32-gcc beacon.c aes.c cJSON.c lb2/lb2.c lb2/curve25519-donna.c lb2/randombytes_impl.c lb2/common/fips202.c lb2/common/sha2.c lb2/mlkem/cbd.c lb2/mlkem/indcpa.c lb2/mlkem/kem.c lb2/mlkem/ntt.c lb2/mlkem/poly.c lb2/mlkem/polyvec.c lb2/mlkem/reduce.c lb2/mlkem/symmetric-shake.c lb2/mlkem/verify.c COFFLoader.o -o beacon.exe -lwinhttp -lcrypt32 -lws2_32 -liphlpapi -lbcrypt -lshlwapi -lrpcrt4 -lole32 -loleaut32 -luser32 -lntdll -lpsapi -lnetapi32 -lmpr -lsecur32 -DUNICODE -D_UNICODE -D_CRT_SECURE_NO_WARNINGS -I lb2 -I lb2/mlkem -I lb2/common -I .  -DLZ_ALLOW_VM
clean:
	#rm -f beacon.exe beacon.c
upx:
	upx --best --ultra-brute beacon.exe
