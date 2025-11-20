obj-m += kfirewall_app.o

# 内核源码目录路径
# 如果已经在内核源码目录中编译，可以注释掉这一行
KERNELDIR ?= /lib/modules/$(shell uname -r)/build

# 当前目录
PWD := $(shell pwd)

all:
	$(MAKE) -C $(KERNELDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KERNELDIR) M=$(PWD) clean

install:
	sudo insmod kfirewall_app.ko

uninstall:
	sudo rmmod kfirewall_app

reinstall: uninstall install

# 查看模块信息
status:
	sudo lsmod | grep kfirewall_app
