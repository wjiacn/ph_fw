// clang-format off
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/byteorder/generic.h>
// clang-format on
#include "protocoldefine.h"
MODULE_LICENSE("GPL");
MODULE_AUTHOR("i-soft");
MODULE_DESCRIPTION("i-soft application firewall");
MODULE_VERSION("0.1");
static DEFINE_RWLOCK(firewall_lock);

// action  true: 1  false: 0  default: -1
static s32 g_Action = -1;
module_param(g_Action, int, 0644);

// action  true: 1  false: 0  default: -1
static s32 g_DefaultAction = -1;
module_param(g_DefaultAction, int, 0644);

// someip protocol Rule
// someip service id
static s32 g_Target_Service_Id_In = -1;
module_param(g_Target_Service_Id_In, int, 0644);

// clientId
static s32 g_ClientId_In = -1;
module_param(g_ClientId_In, int, 0644);

// methodId
static s32 g_Target_Method_Id_In = -1;
module_param(g_Target_Method_Id_In, int, 0644);

// length  type bool 1:check  0 :no check
static s32 g_Target_Length_Flag_In = -1;
module_param(g_Target_Length_Flag_In, int, 0644);

// major version.
static s32 g_Target_Major_Version_In = -1;
module_param(g_Target_Major_Version_In, int, 0644);

// msg type
static s32 g_Target_Msg_Type_In = -1;
module_param(g_Target_Msg_Type_In, int, 0644);

// protocol version
static s32 g_Target_Pro_Version_In = -1;
module_param(g_Target_Pro_Version_In, int, 0644);

// return code
static s32 g_Target_Ret_Code_In = -1;
module_param(g_Target_Ret_Code_In, int, 0644);

// someip sd Rule

// Entity Type
static s32 g_Sd_EntType_In = -1;
module_param(g_Sd_EntType_In, int, 0644);

// GroupId
static s32 g_Sd_GroupId_In = -1;
module_param(g_Sd_GroupId_In, int, 0644);

// MajorVersion
static s32 g_Sd_MaxMajorVersion_In = -1;
module_param(g_Sd_MaxMajorVersion_In, int, 0644);

// MajorVersion
static s32 g_Sd_MinMajorVersion_In = -1;
module_param(g_Sd_MinMajorVersion_In, int, 0644);

// MinorVersion
static s32 g_Sd_MinMinorVersion_In = -1;
module_param(g_Sd_MinMinorVersion_In, int, 0644);

// MinorVersion
static s32 g_Sd_MaxMinorVersion_In = -1;
module_param(g_Sd_MaxMinorVersion_In, int, 0644);

// serviceInstance Id
static s32 g_Sd_ServiceInstId_In = -1;
module_param(g_Sd_ServiceInstId_In, int, 0644);

// service Id
static s32 g_Sd_ServiceId_In = -1;
module_param(g_Sd_ServiceId_In, int, 0644);

// doip  rule
// dest max addr
static s32 g_DestMaxAddr_In = -1;
module_param(g_DestMaxAddr_In, int, 0644);

// dest min addr
static s32 g_DestMinAddr_In = -1;
module_param(g_DestMinAddr_In, int, 0644);

// inverProtocolVersion
static s32 g_InverProtocolVersion_In = -1;
module_param(g_InverProtocolVersion_In, int, 0644);

// PayLoadLen
static s32 g_PayLoadLen_In = -1;
module_param(g_PayLoadLen_In, int, 0644);

// dest g_PayType_In
static s32 g_PayType_In = -1;
module_param(g_PayType_In, int, 0644);

// ProtocolVersion
static s32 g_ProtocolVersion_In = -1;
module_param(g_ProtocolVersion_In, int, 0644);

// doip  rule
// src max addr
static s32 g_SrcMaxAddr_In = -1;
module_param(g_SrcMaxAddr_In, int, 0644);

// src min addr
static s32 g_SrcMinAddr_In = -1;
module_param(g_SrcMinAddr_In, int, 0644);

// uds Service Id
static s32 g_UdsService_In = -1;
module_param(g_UdsService_In, int, 0644);

//in:1 out 0
static s32 g_InOutFlag = -1;
module_param(g_InOutFlag, int, 0644);

// someip protocol Rule
// someip service id
static s32 g_Target_Service_Id_Out = -1;
module_param(g_Target_Service_Id_Out, int, 0644);

// clientId
static s32 g_ClientId_Out = -1;
module_param(g_ClientId_Out, int, 0644);

// methodId
static s32 g_Target_Method_Id_Out = -1;
module_param(g_Target_Method_Id_Out, int, 0644);

// length  type bool 1:check  0 :no check
static s32 g_Target_Length_Flag_Out = -1;
module_param(g_Target_Length_Flag_Out, int, 0644);

// major version.
static s32 g_Target_Major_Version_Out = -1;
module_param(g_Target_Major_Version_Out, int, 0644);

// msg type
static s32 g_Target_Msg_Type_Out = -1;
module_param(g_Target_Msg_Type_Out, int, 0644);

// protocol version
static s32 g_Target_Pro_Version_Out = -1;
module_param(g_Target_Pro_Version_Out, int, 0644);

// return code
static s32 g_Target_Ret_Code_Out = -1;
module_param(g_Target_Ret_Code_Out, int, 0644);

// someip sd Rule
// Entity Type
static s32 g_Sd_EntType_Out = -1;
module_param(g_Sd_EntType_Out, int, 0644);

// GroupId
static s32 g_Sd_GroupId_Out = -1;
module_param(g_Sd_GroupId_Out, int, 0644);

// MajorVersion
static s32 g_Sd_MaxMajorVersion_Out = -1;
module_param(g_Sd_MaxMajorVersion_Out, int, 0644);

// MajorVersion
static s32 g_Sd_MinMajorVersion_Out = -1;
module_param(g_Sd_MinMajorVersion_Out, int, 0644);

// MinorVersion
static s32 g_Sd_MinMinorVersion_Out = -1;
module_param(g_Sd_MinMinorVersion_Out, int, 0644);

// MinorVersion
static s32 g_Sd_MaxMinorVersion_Out = -1;
module_param(g_Sd_MaxMinorVersion_Out, int, 0644);

// serviceInstance Id
static s32 g_Sd_ServiceInstId_Out = -1;
module_param(g_Sd_ServiceInstId_Out, int, 0644);

// service Id
static s32 g_Sd_ServiceId_Out = -1;
module_param(g_Sd_ServiceId_Out, int, 0644);

// doip  rule
// dest max addr
static s32 g_DestMaxAddr_Out = -1;
module_param(g_DestMaxAddr_Out, int, 0644);

// dest min addr
static s32 g_DestMinAddr_Out = -1;
module_param(g_DestMinAddr_Out, int, 0644);

// inverProtocolVersion
static s32 g_InverProtocolVersion_Out = -1;
module_param(g_InverProtocolVersion_Out, int, 0644);

// PayLoadLen
static s32 g_PayLoadLen_Out = -1;
module_param(g_PayLoadLen_Out, int, 0644);

// dest g_PayType_In
static s32 g_PayType_Out = -1;
module_param(g_PayType_Out, int, 0644);

// ProtocolVersion
static s32 g_ProtocolVersion_Out = -1;
module_param(g_ProtocolVersion_Out, int, 0644);

// doip  rule
// src max addr
static s32 g_SrcMaxAddr_Out = -1;
module_param(g_SrcMaxAddr_Out, int, 0644);

// src min addr
static s32 g_SrcMinAddr_Out = -1;
module_param(g_SrcMinAddr_Out, int, 0644);

// uds Service Id
static s32 g_UdsService_Out = -1;
module_param(g_UdsService_Out, int, 0644);

// 检查SOME/IP协议头有效性
static bool Validate_Someip_Header(Someip_Header_t* hdr, unsigned int dataLen)
{
    // someip 版本号为固定的0x01
    // 检查协议版本
    if (hdr->protocolVersion != SOMEIP_SD_PROTOCOL_VERSION) {
        // pr_info("Invalid someip protocolVersion: 0x%X\n", hdr->protocolVersion);
        return false;
    }

    // 检查消息类型有效性 全SOME/IP 协议类型过滤.
    if ((hdr->messageType != NSI_MT_REQUEST) && (hdr->messageType != NSI_MT_REQUEST_NO_RETURN)
        && (hdr->messageType != NSI_MT_NOTIFICATION) && (hdr->messageType != NSI_MT_RESPONSE)
        && (hdr->messageType != NSI_MT_ERROR) && (hdr->messageType != NSI_TP_REQUEST)
        && (hdr->messageType != NSI_TP_REQUEST_NO_RETURN) && (hdr->messageType != NSI_TP_NOTIFICATION)
        && (hdr->messageType != NSI_TP_RESPONSE) && (hdr->messageType != NSI_TP_ERROR)) {
        // pr_info("Invalid someip messageType: 0x%X\n", hdr->messageType);
        return false;
    }
    // 检查return code.
    if ((hdr->returnCode != NSI_E_OK) && (hdr->returnCode != NSI_E_NOT_OK) && (hdr->returnCode != NSI_E_UNKNOWN_SERVICE)
        && (hdr->returnCode != NSI_E_UNKNOWN_METHOD) && (hdr->returnCode != NSI_E_NOT_READY)
        && (hdr->returnCode != NSI_E_NOT_REACHABLE) && (hdr->returnCode != NSI_E_WRONG_PROTOCOL_VERSION)
        && (hdr->returnCode != NSI_E_WRONG_INTERFACE_VERSION) && (hdr->returnCode != NSI_E_MALFORMED_MESSAGE)
        && (hdr->returnCode != NSI_E_WRONG_MESSAGE_TYPE)) {
        // pr_info("Invalid someip returnCode: 0x%X\n", hdr->returnCode);
        return false;
    }
    return true;
}

// 检查SOME/IP协议头有效性
static bool Validate_Doip_Header(u8* data, unsigned int dataLen)
{
    u16 Type;
    Doip_Header_t* hdr = NULL;
    hdr                = (Doip_Header_t*)(data);
    if (hdr == NULL || dataLen < sizeof(Doip_Header_t)) {
        return false;
    }
    Type = be16_to_cpu(hdr->payloadType);

    // 检查协议版本和反向版本 && 检查负载类型有效性 必须在3个范围内 即:0x00~0x008  0x4001~0x4004 0x8001~0x8003
    if (((hdr->protocolVersion == DOIP_PROTOCOL_VERSION_02 && hdr->inverseVersion == DOIP_INVERSE_VERSION_02)
         || (hdr->protocolVersion == DOIP_PROTOCOL_VERSION_03 && hdr->inverseVersion == DOIP_INVERSE_VERSION_03))
        && ((Type >= DOIP_PAYLOAD_MIN_TYPE && Type <= DOIP_PAYLOAD_CHECK_TYPE08)
            || (Type >= DOIP_PAYLOAD_CHECK_TYPE4001 && Type <= DOIP_PAYLOAD_CHECK_TYPE4004)
            || (Type >= DOIP_PAYLOAD_CHECK_TYPE8001 && Type <= DOIP_PAYLOAD_CHECK_TYPE8003))) {
        return true;
    }

    return false;
}

// 检查是否为SOME/IP协议
static bool Is_Someip_Packet(u8* data, unsigned int dataLen)
{
    Someip_Header_t* hdr = (Someip_Header_t*)data;

    if (hdr == NULL || dataLen < sizeof(Someip_Header_t))
        return false;

    return Validate_Someip_Header(hdr, dataLen);
}

/// @brief // 检查是否为DDS协议
/// @param data
/// @param dataLen
/// @return ture/false
static bool Is_Dds_Packet(const u8* data, unsigned int dataLen) { return false; }

/// @brief // 检查是否为Doip协议
/// @param data
/// @param dataLen
/// @return ture/false
static bool Is_DoIp_Packet(u8* data, unsigned int dataLen) { return Validate_Doip_Header(data, dataLen); }

/// @brief doip对诊断报文做特殊过滤
/// @param data
/// @param len
/// @return成功/失败
static int DoIp_Diag_Filter(const Doip_Header_t* data, int len)
{
    Doip_Payload_t* paylodHdr = NULL;
    u16 destAddr              = 0;
    u16 srcAddr               = 0;
    int ruleCheck             = 1;

    // 判断长度
    if (len < (sizeof(Doip_Payload_t) + sizeof(Doip_Header_t))) {
        // pr_warn("DoIp_Diag_Filter: len is error!\n");
        return ruleCheck;
    }

    paylodHdr = (Doip_Payload_t*)(data + sizeof(Doip_Header_t));
    // 指针判断。
    if (paylodHdr == NULL) {
        return ruleCheck;
    }
    destAddr = be16_to_cpu(paylodHdr->destAddr);
    srcAddr  = be16_to_cpu(paylodHdr->srcAddr);
    // pr_info("DoIp_Diag_Filter destAddr:%x\n", destAddr);
    // pr_info("DoIp_Diag_Filter srcAddr:%x\n", srcAddr);
    // pr_info("DoIp_Diag_Filter uds ServiceId:%x\n", paylodHdr->udsServiceId);

    read_lock(&firewall_lock);

    // 用户配置了 destMaxAddr.
    if (((g_DestMaxAddr_In != -1) && (paylodHdr->destAddr > g_DestMaxAddr_In) && (g_InOutFlag == 1))
        || ((g_DestMaxAddr_Out != -1) && (paylodHdr->destAddr > g_DestMaxAddr_Out) && (g_InOutFlag == 0))) {
        return -1;
    }

    // 用户配置了 destMinAddr.
    if (((g_DestMinAddr_In != -1) && (paylodHdr->destAddr < g_DestMinAddr_In) && (g_InOutFlag == 1))
        || ((g_DestMinAddr_Out != -1) && (paylodHdr->destAddr < g_DestMinAddr_Out) && (g_InOutFlag == 0))) {
        return -1;
    }

    // 用户配置了 srcMaxAddr.
    if (((g_SrcMaxAddr_In != -1) && (paylodHdr->srcAddr > g_SrcMaxAddr_In) && (g_InOutFlag == 1))
        || ((g_SrcMaxAddr_Out != -1) && (paylodHdr->srcAddr > g_SrcMaxAddr_Out) && (g_InOutFlag == 0))) {
        return -1;
    }

    // 用户配置了 srcMinAddr.
    if (((g_SrcMinAddr_In != -1) && (paylodHdr->srcAddr < g_SrcMinAddr_In) && (g_InOutFlag == 1))
        || ((g_SrcMinAddr_Out != -1) && (paylodHdr->srcAddr < g_SrcMinAddr_Out) && (g_InOutFlag == 0))) {
        return -1;
    }

    if (((g_UdsService_In != -1) && (paylodHdr->udsServiceId != g_UdsService_In) && (g_InOutFlag == 1))
        || ((g_UdsService_Out != -1) && (paylodHdr->udsServiceId != g_UdsService_Out) && (g_InOutFlag == 0))) {
        return -1;
    }
    read_unlock(&firewall_lock);
    return ruleCheck;
}

/// @brief  过滤一个Doip包
/// @param data
/// @param len
/// @return 成功/失败
static int Doip_Single_Filter(const Doip_Header_t* doiph, int totalLen)
{
    // 获取Doip协议头
    u16 doipType  = 0;
    u32 doipLen   = 0;
    int ruleCheck = 1;

    // 一个tcp 或者udp包可能有多个doip协议.暂时先不调试多doip协议.
    // 网络字节序转换。
    doipType = be16_to_cpu(doiph->payloadType);
    doipLen  = be32_to_cpu(doiph->payloadLen);
    // pr_info("Doip_Filter  ProtocolVersion:0x %X\n", doiph->protocolVersion);
    // pr_info("Doip_Filter  InverseProtocolVersion:0x %X\n", doiph->inverseVersion);
    // pr_info("Doip_Filter  payloadType:0x %X\n", doipType);
    // pr_info("Doip_Filter  payloadLen:0x %X\n", doipLen);
    // 用户配置了 type.
    read_lock(&firewall_lock);
    if (((g_PayType_In != -1) && (doipType != g_PayType_In - 1) && (g_InOutFlag == 1))
        || ((g_PayType_Out != -1) && (doipType != g_PayType_Out - 1) && (g_InOutFlag == 0))) {
        return -1;
    }

    // 用户配置了 len.
    if (((g_PayLoadLen_In != -1) && (doipLen != g_PayLoadLen_In) && (g_InOutFlag == 1))
        || ((g_PayLoadLen_Out != -1) && (doipLen != g_PayLoadLen_Out) && (g_InOutFlag == 0))) {
        return -1;
    }

    // 用户配置了 protocolVersion.
    if (((g_ProtocolVersion_In != -1) && (doipLen != g_ProtocolVersion_In) && (g_InOutFlag == 1))
        || ((g_ProtocolVersion_Out != -1) && (doipLen != g_ProtocolVersion_Out) && (g_InOutFlag == 0))) {
        return -1;
    }

    // 用户配置了 inverseVersion.
    if (((g_InverProtocolVersion_In != -1) && (doiph->inverseVersion != g_InverProtocolVersion_In)
         && (g_InOutFlag == 1))
        || ((g_InverProtocolVersion_Out != -1) && (doiph->inverseVersion != g_InverProtocolVersion_Out)
            && (g_InOutFlag == 0))) {
        return -1;
    }

    // 处理 dest/src Addr 以及 uds serviceId
    if (doipType == DOIP_PAYLOAD_DIAGNOSTIC_MESSAGE) {
        ruleCheck = DoIp_Diag_Filter(doiph, totalLen);
    }
    // 逐个字段比对之后,确认是否所有都match 如果都match 则 对应aciton做对应处理。
    if (ruleCheck == 1) {
        // DF_DROP 用户设置 action为DROP 则满足所有规则后 执行DROP. 只在block的情况下打印协议头信息.
        if (g_Action == 0) {
            pr_info(
                "Firewall-doip-Drop:ProtocolVersion = 0x%X, InverseProtocolVersion= 0x%X, PayloadType:0x%02X, "
                "PayloadLen: 0x%04X \n",
                doiph->protocolVersion, doiph->inverseVersion, doipType, doipLen);
            ruleCheck = -1;
        }
    }

    //如果不match 参考 defaultaction值 打印 log。
    if (ruleCheck == -1) {
        //drop
        if (g_DefaultAction == 0) {
            pr_info(
                "Firewall-doip-Drop:ProtocolVersion = 0x%X, InverseProtocolVersion= 0x%X, PayloadType:0x%02X, "
                "PayloadLen: 0x%04X \n",
                doiph->protocolVersion, doiph->inverseVersion, doipType, doipLen);
        }
        //如果不 match 则 返回ACCPET
        else if (g_DefaultAction == 1) {
            ruleCheck = 1;
        }
    }
    read_unlock(&firewall_lock);
    return ruleCheck;
}

/// @brief doip协议 防火墙过滤
/// @param data
/// @param len
/// @return
static bool Doip_Filter(u8* data, int len)
{
    int offset    = 0;
    int ruleCheck = 0;
    int payLen    = 0;
    int packetLen = 0;
    //pr_info("Doip_Filter in !\n");
    // 长度小于DOIP头 直接返回.
    if (len < DOIP_HEADER_LENGTH) {
        return true;
    }

    while (offset + DOIP_HEADER_LENGTH < len) {
        // 安全地读取报文头
        const Doip_Header_t* header = (const Doip_Header_t*)(data + offset);
        //协议头和长度判断
        if (header == NULL || (header->payloadLen + DOIP_HEADER_LENGTH > len)) {
            break;
        }
        // 每个包过滤
        ruleCheck = Doip_Single_Filter(header, header->payloadLen + DOIP_HEADER_LENGTH);
        if (ruleCheck == -1) {
            return false;
        }
        /* 解析载荷长度 */
        payLen    = be32_to_cpu(header->payloadLen);
        packetLen = DOIP_HEADER_LENGTH + payLen;

        // 长度如果超过了buffer长度 退出.
        if (packetLen + offset > len) {
            break;
        }
        /* 移动到下一个数据包 */
        offset += packetLen;
    }
    return true;
}

/// @brief someip sd 实际过滤
/// @param sdEntity
/// @param flag
/// @return 1:匹配全成功(action=accept) 0:匹配全成功(action = drop)  -1: 匹配不成功
static int Someip_SD_Entitys_Filter(u8* data)
{
    Someip_Sd_Entry_t* sdEntity = (Someip_Sd_Entry_t*)data;
    int ruleCheck               = 1;
    // 网络字节序转换为主机字节序
    sdEntity->u1 = be32_to_cpu(sdEntity->u1);
    sdEntity->u2 = be32_to_cpu(sdEntity->u2);
    sdEntity->u3 = be32_to_cpu(sdEntity->u3);

    // pr_info("Someip_SD_Entitys_Filter: get in\n");
    // pr_info("SOME/IP SD entitys  entryType: 0x%x\n", sdEntity->type);
    // pr_info("SOME/IP SD entitys  major: 0x%x\n", sdEntity->major);
    // pr_info("SOME/IP SD entitys  minor: 0x%x\n", sdEntity->minor);
    // //pr_info("SOME/IP SD entitys  length: 0x%02X\n", sdEntity->gid);
    // pr_info("SOME/IP SD entitys  inst: 0x%02X\n", sdEntity->inst);
    // pr_info("SOME/IP SD entitys  serv: 0x%2X\n", sdEntity->serv);

    if (sdEntity == NULL) {
        return ruleCheck;
    }
    read_lock(&firewall_lock);
    //
    if (((g_Sd_MaxMajorVersion_In != -1) && (sdEntity->major > g_Sd_MaxMajorVersion_In) && (g_InOutFlag == 1))
        || ((g_Sd_MaxMajorVersion_Out != -1) && (sdEntity->major > g_Sd_MaxMajorVersion_Out) && (g_InOutFlag == 0))) {
        //pr_info("SOME/IP SD maxmajor not match!\n");
        ruleCheck = -1;
    }

    if (((g_Sd_MinMajorVersion_In != -1) && (sdEntity->major < g_Sd_MinMajorVersion_In) && (g_InOutFlag == 1))
        || ((g_Sd_MinMajorVersion_Out != -1) && (sdEntity->major < g_Sd_MinMajorVersion_Out) && (g_InOutFlag == 0))) {
        //pr_info("SOME/IP SD minmajor not match!\n");
        ruleCheck = -1;
    }

    // check Entity Type.  0x06 and 0x07需要校验 EventGroupId 其他场景为校验MinorVersion
    if (((sdEntity->type == 0x06 || sdEntity->type == 0x07) && (g_Sd_GroupId_In != -1) && (g_InOutFlag == 1)
         && (sdEntity->gid != g_Sd_GroupId_In))
        || ((sdEntity->type == 0x06 || sdEntity->type == 0x07) && (g_Sd_GroupId_Out != -1) && (g_InOutFlag == 0)
            && (sdEntity->gid != g_Sd_GroupId_Out))) {
        // pr_info("SOME/IP SD group not match!\n");
        ruleCheck = -1;
    }

    if ((((sdEntity->type != 0x06 && sdEntity->type != 0x07)) && (g_Sd_MinMajorVersion_In != -1)
         && (sdEntity->minor < g_Sd_MinMajorVersion_In) && (g_InOutFlag == 1))
        || (((sdEntity->type != 0x06 && sdEntity->type != 0x07)) && (g_Sd_MinMajorVersion_Out != -1)
            && (sdEntity->minor < g_Sd_MinMajorVersion_Out) && (g_InOutFlag == 0))) {
        //pr_info("SOME/IP SD minor not match!\n");
        ruleCheck = -1;
    }

    if ((((sdEntity->type != 0x06 && sdEntity->type != 0x07)) && (g_Sd_MaxMinorVersion_In != -1)
         && (sdEntity->minor > g_Sd_MaxMinorVersion_In) && (g_InOutFlag == 1))
        || (((sdEntity->type != 0x06 && sdEntity->type != 0x07)) && (g_Sd_MinMajorVersion_Out != -1)
            && (sdEntity->minor > g_Sd_MaxMinorVersion_Out) && (g_InOutFlag == 0))) {
        //pr_info("SOME/IP SD minor not match!\n");
        ruleCheck = -1;
    }

    // 用户配置了inst
    if (((g_Sd_ServiceInstId_In != -1) && (sdEntity->inst != g_Sd_ServiceInstId_In) && (g_InOutFlag == 1))
        || ((g_Sd_ServiceInstId_Out != -1) && (sdEntity->inst != g_Sd_ServiceInstId_Out) && (g_InOutFlag == 0))) {
        //pr_info("SOME/IP SD inst not match!\n");
        ruleCheck = -1;
    }
    // 用户配置了 serverinterface id
    if (((g_Sd_ServiceId_In != -1) && (sdEntity->serv != g_Sd_ServiceId_In) && (g_InOutFlag == 1))
        || ((g_Sd_ServiceId_Out != -1) && (sdEntity->serv != g_Sd_ServiceId_Out) && (g_InOutFlag == 0))) {
        //pr_info("SOME/IP SD serv not match!\n");
        ruleCheck = -1;
    }

    // 逐个字段比对之后,确认是否所有都match 如果都match 则 对应aciton做对应处理。
    if (ruleCheck == 1) {
        // DF_DROP 用户设置 action为DROP 则满足所有规则后 执行DROP. 只在block的情况下打印协议头信息.
        if (g_Action == 0) {
            pr_info(
                "Firewall-someip-sd-Drop:Service Id = 0x%02X, Service InstanceId = 0x0x%02X, MajorVersion:0x%X, EntityType: 0x%X, \
                    MinorVerison: 0x%04X, EventGroupId: 0x%2X \n",
                sdEntity->serv, sdEntity->inst, sdEntity->major, sdEntity->type, sdEntity->minor, sdEntity->gid);
            ruleCheck = -1;
        }
    }
    //如果不match 参考 defaultaction值 打印 log。
    if (ruleCheck == -1) {
        //drop
        if (g_DefaultAction == 0) {
            pr_info(
                "Firewall-someip-sd-Drop:Service Id = 0x%02X, Service InstanceId = 0x0x%02X, MajorVersion:0x%X, EntityType: 0x%X, \
                    MinorVerison: 0x%04X, EventGroupId: 0x%2X \n",
                sdEntity->serv, sdEntity->inst, sdEntity->major, sdEntity->type, sdEntity->minor, sdEntity->gid);
        }
        //如果不 match 则 返回ACCPET
        else if (g_DefaultAction == 1) {
            ruleCheck = 1;
        }
    }
    read_unlock(&firewall_lock);
    //pr_info("Someip_SD_Entitys_Filter return value :%d\n", ruleCheck);
    return ruleCheck;
}

/// @brief  SOMEIP SD 协议 过滤（按照一个someip报文中只有一个someipsd 报文处理）
/// @param data
/// @param dataLen
/// @return 过滤成功/失败
static int Someip_Sd_Filter(u8* data, int dataLen)
{
    Someip_Sd_Header_t* sdHdr;
    Someip_Header_t* hdr = NULL;
    int ruleCheck        = 1;
    int entLen           = 0;
    u32* entityLenPtr    = NULL;
    u8* ents             = NULL;
    // Entity 个数. 如果非过滤问题导致出错 直接返回 ture.
    int entitys = 0;
    hdr         = (Someip_Header_t*)data;
    // pr_info("Someip_Sd_Filter: get in\n");
    // pr_info("SOME/IP SD  over TCP packet: Service ID = 0x%04x\n", be16_to_cpu(hdr->serviceId));
    // pr_info("SOME/IP SD  over TCP packet: method ID = 0x%04x\n", be16_to_cpu(hdr->methodId));
    // pr_info("SOME/IP SD  protocol length: 0x%02X\n", be32_to_cpu(hdr->length));
    // pr_info("SOME/IP SD  protocol clientId: 0x%02X\n", be16_to_cpu(hdr->clientId));
    // pr_info("SOME/IP SD  protocol sessionId: 0x%02X\n", be16_to_cpu(hdr->sessionId));
    // pr_info("SOME/IP SD  protocol protocolVersion: 0x%X\n", hdr->protocolVersion);
    // pr_info("SOME/IP SD  protocol interfaceVersion: 0x%X\n", hdr->interfaceVersion);
    // pr_info("SOME/IP SD  protocol messageType: 0x%X\n", hdr->messageType);
    // pr_info("SOME/IP SD  protocol returnCode: 0x%X\n", hdr->returnCode);

    sdHdr = (Someip_Sd_Header_t*)(data + sizeof(Someip_Header_t));

    sdHdr->u = be32_to_cpu(sdHdr->u);

    // check len
    if (dataLen < (sizeof(Someip_Header_t) + sizeof(Someip_Sd_Header_t))) {
        return ruleCheck;
    }
    // 获取 entitys 长度
    entityLenPtr = (u32*)(data + sizeof(Someip_Header_t) + sizeof(Someip_Sd_Header_t));
    entLen       = be32_to_cpu(*entityLenPtr);

    // len verify. 校验失败不做过滤 直接返回true.
    entitys = entLen / sizeof(Someip_Sd_Entry_t);

    if (entLen != (entitys * sizeof(Someip_Sd_Entry_t)) || entLen == 0) {
        return ruleCheck;
    }

    // buf指针偏移至Entity Array 头位置.
    ents = (u8*)(data + sizeof(Someip_Header_t) + sizeof(Someip_Sd_Header_t) + sizeof(u32));
    // loop check Entiry 每个entity size 16.
    while (entLen > 0) {
        int ret = 1;
        ret     = Someip_SD_Entitys_Filter(ents);
        //drop的报文 跳出循环
        if (ret == -1) {
            return 1;
        }
        entLen -= sizeof(Someip_Sd_Entry_t);
        ents += sizeof(Someip_Sd_Entry_t);
    }
    return ruleCheck;
}

/// @brief someip单包过滤
/// @param data
/// @param dataLen
/// @return 1:匹配全成功(action=accept) 0:匹配全成功(action = drop)  -1: 匹配不成功
static int SomeIp_SinglePacket_Filter(const Someip_Header_t* hdr, u8* data, int dataLen)
{
    s32 ruleCheck = 1;

    // 如果传入的someip包数据不完整,则直接返回ture 防火墙不做过滤。
    if ((be32_to_cpu(hdr->length) + 8) != dataLen) {
        return ruleCheck;
    }
    read_lock(&firewall_lock);
    // 用户配置了 serviceid 并且 no match.  IN_PUT/OUT_PUT  IN:1 PUT:0
    if (((g_Target_Service_Id_In != -1) && (g_Target_Service_Id_In != be16_to_cpu(hdr->serviceId))
         && (g_InOutFlag == 1))
        || ((g_Target_Service_Id_Out != -1) && (g_Target_Service_Id_Out != be16_to_cpu(hdr->serviceId))
            && (g_InOutFlag == 0))) {
        ruleCheck = -1;
    }
    // 用户配置了clientId   并且 no match. IN_PUT/OUT_PUT  IN:1 PUT:0
    if (((g_ClientId_In != -1) && (g_ClientId_In != be16_to_cpu(hdr->clientId)) && (g_InOutFlag == 1))
        || ((g_ClientId_Out != -1) && (g_ClientId_Out != be16_to_cpu(hdr->clientId)) && (g_ClientId_Out == 0))) {
        ruleCheck = -1;
    }

    // 用户配置了 MajorVersion 并且 no match.
    if (((g_Target_Major_Version_In != -1) && (g_Target_Major_Version_In != hdr->interfaceVersion)
         && (g_InOutFlag == 1))
        || ((g_Target_Major_Version_Out != -1) && (g_Target_Major_Version_Out != hdr->interfaceVersion)
            && (g_InOutFlag == 0))) {
        ruleCheck = -1;
    }
    // 用户配置了 messageType 并且 no match.
    if (((g_Target_Msg_Type_In != -1) && (g_Target_Msg_Type_In != hdr->messageType) && (g_InOutFlag == 1))
        || ((g_Target_Msg_Type_Out != -1) && (g_Target_Msg_Type_Out != hdr->messageType) && (g_InOutFlag == 0)))

    {
        ruleCheck = -1;
    }

    // 用户配置了 methodid 并且 no match.
    if (((g_Target_Method_Id_In != -1) && (g_Target_Method_Id_In != be16_to_cpu(hdr->methodId)) && (g_InOutFlag == 1))
        || ((g_Target_Method_Id_Out != -1) && (g_Target_Method_Id_Out != be16_to_cpu(hdr->methodId))
            && (g_InOutFlag == 0))) {
        ruleCheck = -1;
    }
    // 用户配置了 protocol Version 并且 no match.
    if (((g_Target_Pro_Version_In != -1) && (g_Target_Pro_Version_In != hdr->protocolVersion) && (g_InOutFlag == 1))
        || ((g_Target_Pro_Version_Out != -1) && (g_Target_Pro_Version_Out != hdr->protocolVersion)
            && (g_InOutFlag == 0))) {
        ruleCheck = -1;
    }

    // 用户配置了 serviceid 并且 no match.
    if (((g_Target_Ret_Code_In != -1) && (g_Target_Ret_Code_In != hdr->returnCode) && (g_InOutFlag == 1))
        || ((g_Target_Ret_Code_Out != -1) && (g_Target_Ret_Code_Out != hdr->returnCode) && (g_InOutFlag == 0))) {
        ruleCheck = -1;
    }

    // 用户配置了 lengthVerfication 并且 no match.
    if ((g_Target_Length_Flag_In == 1 && g_InOutFlag == 1) || (g_Target_Length_Flag_Out == 1 && g_InOutFlag == 0)) {
        if (dataLen != (be32_to_cpu(hdr->length) + 8)) {
            ruleCheck = -1;
        }
    }

    // SD类型报文
    if ((be16_to_cpu(hdr->serviceId) == SOMEIP_SD_SERVICE_ID) && (be16_to_cpu(hdr->methodId) == SOMEIP_SD_METHOD_ID)
        && (hdr->protocolVersion == SOMEIP_SD_PROTOCOL_VERSION)
        && (hdr->interfaceVersion == SOMEIP_SD_INTERFACE_VERSION) && (hdr->messageType == SOMEIP_SD_MESSAGE_TYPE)
        && (hdr->returnCode == SOMEIP_SD_RETURN_CODE)) {
        ruleCheck = Someip_Sd_Filter(data, dataLen);
        pr_info("get  someip_sd ret:%d\n", ruleCheck);
    }

    // 逐个字段比对之后,确认是否所有都match 如果都match 则 对应aciton做对应处理。
    if (ruleCheck == 1) {
        // DF_DROP 用户设置 action为DROP 则满足所有规则后 执行DROP. 只在block的情况下打印协议头信息.
        if (g_Action == 0) {
            pr_info(
                "Firewall-someip-Drop:Service Id = 0x%04X, method Id = 0x0x%04X, length:0x%02X, clientId: 0x%02X, \
                    protocolVersion: 0x%X, interfaceVersion: 0x%X, messageType: 0x%X, returnCode: 0x%X \n",
                be16_to_cpu(hdr->serviceId), be16_to_cpu(hdr->methodId), be32_to_cpu(hdr->length),
                be16_to_cpu(hdr->clientId), hdr->protocolVersion, hdr->interfaceVersion, hdr->messageType,
                hdr->returnCode);
            ruleCheck = -1;
        }
    }

    //如果不match 参考 defaultaction值 打印 log。
    if (ruleCheck == -1) {
        //drop
        if (g_DefaultAction == 0) {
            pr_info(
                "Firewall-someip-Drop:Service Id = 0x%04X, method Id = 0x0x%04X, length:0x%02X, clientId: 0x%02X, \
                    protocolVersion: 0x%X, interfaceVersion: 0x%X, messageType: 0x%X, returnCode: 0x%X \n",
                be16_to_cpu(hdr->serviceId), be16_to_cpu(hdr->methodId), be32_to_cpu(hdr->length),
                be16_to_cpu(hdr->clientId), hdr->protocolVersion, hdr->interfaceVersion, hdr->messageType,
                hdr->returnCode);
        }
        //如果不 match 则 返回ACCPET
        else if (g_DefaultAction == 1) {
            ruleCheck = 1;
        }
    }
    read_unlock(&firewall_lock);
    return ruleCheck;
}

/// @brief // someip协议过滤
/// @param someipHdr
/// @return ture/false
static bool Someip_Filter(u8* data, int dataLen)
{
    //  取第一个包计算长度
    int offset = 0;
    // 接收单个packet处理
    int ruleCheck = 0;
    // 循环someip包体len
    int payLen = 0;
    // 每个包长度
    int packetLen = 0;

    while (offset + SOMEIP_HEADER_LENGTH_ALL < dataLen) {
        // 安全地读取报文头
        const Someip_Header_t* header = (const Someip_Header_t*)(data + offset);
        if (header == NULL) {
            break;
        }
        // 每个包过滤
        ruleCheck = SomeIp_SinglePacket_Filter(header, data, be32_to_cpu(header->length) + SOMEIP_HEADER_LENGTH);
        //如果有drop 则直接返回 不需要再继续循环。
        if (ruleCheck == -1) {
            return false;
        }
        /* 解析载荷长度 */
        payLen    = be32_to_cpu(header->length);
        packetLen = SOMEIP_HEADER_LENGTH_ALL + payLen;

        // 长度如果超过了buffer长度 退出.
        if (packetLen + offset > dataLen) {
            break;
        }
        /* 移动到下一个数据包 */
        offset += packetLen;
    }
    return true;
}

/// @brief 应用层协议实际过滤处理
/// @param data
/// @param data_len
/// @param protocolType
/// @return NF_ACCEPT/NF_DROP
static bool Filter_By_Protocol(u8* data, unsigned int dataLen, int protocolType)
{
    bool filterCheck;
    filterCheck = true;
    // 记录协议类型
    // pr_info("Filtering %d bytes for protocol type %d\n", dataLen, protocolType);
    switch (protocolType) {
        case PROTOCOL_SOMEIP:
            filterCheck = Someip_Filter(data, dataLen);
            break;
        case PROTOCOL_SOMEIP_SD:
            /* code */
            break;

        case PROTOCOL_DDS:
            /* code */
            break;

        case PROTOCOL_DOIP:
            filterCheck = Doip_Filter(data, dataLen);
            break;

        case PROTOCOL_PAYLOAD_PYTTEN:
            /* code */
            break;
        default:
            break;
    }
    return filterCheck;
}

// 检查TCP/UDP数据包中的协议
static int Check_Packet_Protocol(struct sk_buff* skb, struct iphdr* iph)
{
    unsigned int totalLen   = 0;
    unsigned int payloadLen = 0;
    u8* payloadData         = NULL;
    int protocolType        = PROTOCOL_UNKNOWN;

    // 计算传输层协议  payload协议
    if (iph->protocol == IPPROTO_TCP) {  // 计算TCP载荷位置和长度
        // 如果解析tcp协议头报错不做过滤
        if (!(tcp_hdr(skb))) {
            pr_info("Failed to  get tcp_hdr\n");
            return NF_ACCEPT;
        }
        totalLen    = ntohs(iph->tot_len);
        payloadLen  = totalLen - (iph->ihl * 4) - ((tcp_hdr(skb)->doff * 4));
        payloadData = (u8*)tcp_hdr(skb) + (tcp_hdr(skb)->doff * 4);
    } else if (iph->protocol == IPPROTO_UDP) {
        // 如果解析udp协议头报错不做过滤
        if (!(udp_hdr(skb))) {
            pr_info("Failed to  get udp_hdr\n");
            return NF_ACCEPT;
        }
        // pr_info("parser UDP patcket!\n");
        //  计算UDP载荷位置和长度
        totalLen    = ntohs(iph->tot_len);
        payloadLen  = totalLen - (iph->ihl * 4) - sizeof(struct udphdr);
        payloadData = (u8*)udp_hdr(skb) + sizeof(struct udphdr);
    }
    // 应用层用其他传输协议 不做任何处理.
    else {
        return NF_ACCEPT;
    }

    // someip
    if (Is_Someip_Packet(payloadData, payloadLen)) {
        protocolType = PROTOCOL_SOMEIP;
    }
    // doip
    else if (Is_DoIp_Packet(payloadData, payloadLen)) {
        protocolType = PROTOCOL_DOIP;
    }
    // dds
    else if (Is_Dds_Packet(payloadData, payloadLen)) {
        protocolType = PROTOCOL_DDS;
    }
    // //  payload pytten 不需要单独做判断.
    // else if (Is_Payload_Packet())
    // {
    //     protocolType = PROTOCOL_PAYLOAD_PYTTEN;
    // }
    else {
        protocolType = PROTOCOL_UNKNOWN;
    }

    // 执行协议特定过滤
    if (!Filter_By_Protocol(payloadData, payloadLen, protocolType)) {
        //pr_info("Packet block by protocol filter\n");
        return NF_DROP;
    }
    return NF_ACCEPT;
}

// Netfilter钩子函数
static unsigned int App_Protocol_Filter_Input(void* priv, struct sk_buff* skb, const struct nf_hook_state* state)
{
    struct iphdr* iph;
    if (skb == NULL) {
        return NF_ACCEPT;
    }
    iph = ip_hdr(skb);
    if (iph == NULL) {
        return NF_ACCEPT;
    }

    // 确保数据包是线性的，可以安全访问
    if (skb_linearize(skb) != 0) {
        pr_info("Failed to linearize skb\n");
        return NF_ACCEPT;
    }

    // 判断协议类型
    return Check_Packet_Protocol(skb, iph);
}

// Netfilter钩子函数
static unsigned int App_Protocol_Filter_Output(void* priv, struct sk_buff* skb, const struct nf_hook_state* state)
{
    struct iphdr* iph;
    if (skb == NULL) {
        return NF_ACCEPT;
    }
    iph = ip_hdr(skb);
    if (iph == NULL) {
        return NF_ACCEPT;
    }

    // 确保数据包是线性的，可以安全访问
    if (skb_linearize(skb) != 0) {
        pr_info("Failed to linearize skb\n");
        return NF_ACCEPT;
    }

    // 判断协议类型
    return Check_Packet_Protocol(skb, iph);
}

// Netfilter钩子结构体
static struct nf_hook_ops g_Nfho[] = {
    // input hook点
    {
        .hook     = App_Protocol_Filter_Input,
        .pf       = PF_INET,
        .hooknum  = NF_INET_LOCAL_IN,
        .priority = NF_IP_PRI_SECURITY,
    },
    // output hook点
    {
        .hook     = App_Protocol_Filter_Output,
        .pf       = PF_INET,
        .hooknum  = NF_INET_LOCAL_OUT,
        .priority = NF_IP_PRI_SECURITY,
    },
};
// 模块初始化函数
static int __init Someip_Filter_Init(void)
{
    int ret = nf_register_net_hooks(&init_net, g_Nfho, ARRAY_SIZE(g_Nfho));
    // 注册钩子 INPUT
    if (ret < 0) {
        pr_warn("input/output register failed!\n");
        return ret;
    }
    pr_info("ap firewall kernel module loaded succefully!\n");
    return 0;
}

// 模块退出函数
static void __exit Someip_Filter_Exit(void)
{
    nf_unregister_net_hooks(&init_net, g_Nfho, ARRAY_SIZE(g_Nfho));
    pr_info("ap firewall kernel module  unloaded\n");
}

module_init(Someip_Filter_Init);
module_exit(Someip_Filter_Exit);
