cmake_minimum_required(VERSION 3.10)
project(FwKernelModule)

# 自动检测内核版本
execute_process(
    COMMAND uname -r
    OUTPUT_VARIABLE KERNEL_VERSION
    OUTPUT_STRIP_TRAILING_WHITESPACE
)

# 设置内核构建目录
set(KERNEL_DIR /lib/modules/${KERNEL_VERSION}/build)

# 设置你的内核模块名称，不包括 '.ko' 后缀
set(MODULE_NAME kfirewall_app)

# 添加自定义目标来构建内核模块
add_custom_target(${MODULE_NAME}_module ALL
    COMMAND make -C ${KERNEL_DIR} M=${CMAKE_CURRENT_SOURCE_DIR} modules
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Building kernel module ${MODULE_NAME}.ko using Kbuild"
)

# 可选：添加清理目标
add_custom_target(clean_${MODULE_NAME}
    COMMAND make -C ${KERNEL_DIR} M=${CMAKE_CURRENT_SOURCE_DIR} clean
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Cleaning kernel module ${MODULE_NAME}"
)


# 2. 安装内核模块到指定位置
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/kfirewall_app.ko
    DESTINATION ${CMAKE_INSTALL_BINDIR}
    OPTIONAL
)

install(
	DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/
	DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ara/fw/kernalModule
	COMPONENT dev
	FILES_MATCHING PATTERN "*.h"
	)



# # 2. 安装内核模块到指定位置
# install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/kfirewall_app.ko
#     DESTINATION ${CMAKE_INSTALL_PREFIX}/bin 
#     OPTIONAL
# )

# install(
# 	DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/
# 	DESTINATION ${CMAKE_INSTALL_PREFIX}/include/ara/fw/kernalModule
# 	COMPONENT dev
# 	FILES_MATCHING PATTERN "*.h"
# 	)

