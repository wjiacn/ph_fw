// Copyright 2021 iSoft Infrastructure Software Co., Ltd
/**
 * @copyright   普华基础软件
 * @file    protocoldefine.h
 * @brief   防火墙应用层协议结构
 * @details 防火墙应用层协议结构
 * @date    2025-09-12
 * @author  jzy
 ********************************
 * @par 修改日志:
 * <table>
 * <tr><th>Date        <th>Version  <th>Author      <th>Description
 * <tr><td>2025-09-12  <td>0.1      <td>jzy      <td>创建初始版本
 * </table>
 */
#ifndef ARA_FW_KERNAL_MODULE_PROTOCOLDEFINE_H_
#define ARA_FW_KERNAL_MODULE_PROTOCOLDEFINE_H_
#include <linux/types.h>


//序列化数组长度
#define MAXRULESNUM 5

//各个协议数组最大长度
#define MAXRULESBYPROTOCOL 50

// 协议标识
#define PROTOCOL_SOMEIP         0x01
#define PROTOCOL_DDS            0x02
#define PROTOCOL_SOMEIP_SD      0x03
#define PROTOCOL_DOIP           0x04
#define PROTOCOL_PAYLOAD_PYTTEN 0x05
#define PROTOCOL_UNKNOWN        0xff

/**
 *  SOME/IP  Message Type
 */
/** A request expecting a response (even void) */
#define NSI_MT_REQUEST 0x00
/** A fire&forget request */
#define NSI_MT_REQUEST_NO_RETURN 0x01
/** A request of a notification/event callback expecting no response */
#define NSI_MT_NOTIFICATION 0x02
/** The response message */
#define NSI_MT_RESPONSE 0x80
/** The response containing an error */
#define NSI_MT_ERROR 0x81
/** A TP request expecting a response (even void) */
#define NSI_TP_REQUEST 0x20
/** A TP fire&forget request */
#define NSI_TP_REQUEST_NO_RETURN 0x21
/** A TP request of a notification/event callback expecting no response */
#define NSI_TP_NOTIFICATION 0x22
/** The TP response message */
#define NSI_TP_RESPONSE 0x23
/** The TP response containing an error */
#define NSI_TP_ERROR 0x24

/**
 *  SOME/IP  Return Code
 */
/** No error occurred */
#define NSI_E_OK 0x00
/** An unspecified error occurred */
#define NSI_E_NOT_OK 0x01
/** The requested Service ID is unknown. */
#define NSI_E_UNKNOWN_SERVICE 0x02
/** The requested Method ID is unknown. Service ID is known. */
#define NSI_E_UNKNOWN_METHOD 0x03
/** Service ID and Method ID are known. Application not running. */
#define NSI_E_NOT_READY 0x04
/** System running the service is not reachable (internal error code only). */
#define NSI_E_NOT_REACHABLE 0x05
/** A timeout occurred (internal error code only). */
#define NSI_E_TIMEOUT 0x06
/** Version of SOME/IP protocol not supported */
#define NSI_E_WRONG_PROTOCOL_VERSION 0x07
/** Interface version mismatch */
#define NSI_E_WRONG_INTERFACE_VERSION 0x08
/** Deserialization error, so that payload cannot be deserialized. */
#define NSI_E_MALFORMED_MESSAGE 0x09
/** An unexpected message type was received (e.g. */
#define NSI_E_WRONG_MESSAGE_TYPE 0x0a

/**
 * @anchor  SOME/IP SD报文判断格式
 */
/**  someip sd  service id */
#define SOMEIP_SD_SERVICE_ID 0xffff
/**  someip sd  method id */
#define SOMEIP_SD_METHOD_ID 0x8100
/**  someip sd  protocol version*/
#define SOMEIP_SD_PROTOCOL_VERSION 0x01
/**  someip sd  interface version*/
#define SOMEIP_SD_INTERFACE_VERSION 0x01
/**  someip sd  msg type*/
#define SOMEIP_SD_MESSAGE_TYPE 0x02
/**  someip sd  return code*/
#define SOMEIP_SD_RETURN_CODE 0x00

// SOMEIP SERVICE ID+ METHOD ID + LENGTH  |--2bit--|--2bit--|--4bit--|
#define SOMEIP_HEADER_LENGTH 0x08

// SOMEIP SERVICE ID+ METHOD ID + LENGTH+....
#define SOMEIP_HEADER_LENGTH_ALL 0x10

// DOIP  |--1bit--|--1bit--|--2bit--|--4bit--|
#define DOIP_HEADER_LENGTH 8
/* DoIP 负载类型 */
#define DOIP_PAYLOAD_DIAGNOSTIC_MESSAGE 0x8001

/* DoIP 协议版本 */
#define DOIP_PROTOCOL_VERSION_02 0x02
#define DOIP_INVERSE_VERSION_02  0xFD
#define DOIP_PROTOCOL_VERSION_03 0x03
#define DOIP_INVERSE_VERSION_03  0xFC

/* DoIP type最大最小值 */
#define DOIP_PAYLOAD_MIN_TYPE       0x00
#define DOIP_PAYLOAD_CHECK_TYPE08   0x0008
#define DOIP_PAYLOAD_CHECK_TYPE4001 0x4001
#define DOIP_PAYLOAD_CHECK_TYPE4004 0x4004
#define DOIP_PAYLOAD_CHECK_TYPE8001 0x8001
#define DOIP_PAYLOAD_CHECK_TYPE8003 0x8003

// SOME/IP协议头结构
typedef struct __attribute__((packed))
{
    u16 serviceId;
    u16 methodId;
    u32 length;
    u16 clientId;
    u16 sessionId;
    u8 protocolVersion;
    u8 interfaceVersion;
    u8 messageType;
    u8 returnCode;
} Someip_Header_t;

/// @brief someip Parse结构.
typedef struct __attribute__((packed))
{
    u16 serviceId;
    u16 methodId;
    u32 length;
    u16 clientId;
    u16 sessionId;
    u8 protocolVersion;
    u8 interfaceVersion;
    u8 messageType;
    u8 returnCode;
    s32 action;
} Someip_Header_Parse_t;

// SOME/IP  SD 协议头结构
typedef struct __attribute__((packed))
{
    union
    {
        struct
        {
            uint32_t reserved : 24;
            uint32_t flags : 8;
        };
        uint32_t u;
    };
} Someip_Sd_Header_t;




// SOME/IP  SD 协议头结构
typedef struct __attribute__((packed))
{
    u8 type;
    u8 opt[2];
    union
    {
        struct
        {
            u8 n1 : 4;
            u8 n0 : 4;
        };
        u8 n;
    } optc;

    union
    {
        struct
        {
            u32 inst : 16;
            u32 serv : 16;
        };
        u32 u1;
    };
    union
    {
        struct
        {
            u32 ttl : 24;
            u32 major : 8;
        };
        u32 u2;
    };
    union
    {
        /* PRS_SOMEIPSD_00270
         * PRS_SOMEIPSD_00389
         */
        struct
        {
            u32 gid : 16;
            u32 counter : 4;
            u32 reserved2 : 3;
            u32 init : 1;
            u32 reserved1 : 8;
        };
        /* PRS_SOMEIPSD_00269 */
        u32 minor;
        u32 u3;
    };

} Someip_Sd_Entry_t;


// SOME/IP  SD 协议头结构
typedef struct __attribute__((packed))
{
    u8 type;
    u8 opt[2];
    union
    {
        struct
        {
            u8 n1 : 4;
            u8 n0 : 4;
        };
        u8 n;
    } optc;

    union
    {
        struct
        {
            u32 inst : 16;
            u32 serv : 16;
        };
        u32 u1;
    };
    union
    {
        struct
        {
            u32 ttl : 24;
            u32 major : 8;
        };
        u32 u2;
    };
    union
    {
        /* PRS_SOMEIPSD_00270
         * PRS_SOMEIPSD_00389
         */
        struct
        {
            u32 gid : 16;
            u32 counter : 4;
            u32 reserved2 : 3;
            u32 init : 1;
            u32 reserved1 : 8;
        };
        /* PRS_SOMEIPSD_00269 */
        u32 minor;
        u32 u3;
    };
    s32 action;

} Someip_Sd_Entry_Parse_t;


// DoIP协议头结构 (根据ISO 13400-2)
typedef struct __attribute__((packed))
{
    __u8 protocolVersion;
    __u8 inverseVersion;
    __u16 payloadType;
    __u32 payloadLen;
} Doip_Header_t;

// DoIP type = 0x8001 报文体
typedef struct __attribute__((packed))
{
    __u16 srcAddr;     /* 源地址  */
    __u16 destAddr;    /* 目标地址  */
    __u8 udsServiceId; /* uds service id */
} Doip_Payload_t;

// DoIP协议头结构 (根据ISO 13400-2)
typedef struct __attribute__((packed))
{
    __u8 protocolVersion;
    __u8 inverseVersion;
    __u16 payloadType;
    __u32 payloadLen;
    s32 action;
} Doip_Header_Parse_t;

// DoIP type = 0x8001 报文体
typedef struct __attribute__((packed))
{
    __u16 srcAddr;     /* 源地址  */
    __u16 destAddr;    /* 目标地址  */
    __u8 udsServiceId; /* uds service id */
    s32 action;
} Doip_Payload_Parse_t;


// DDS RTPS协议头结构 (简化版)
typedef struct __attribute__((packed))
{
    u8 magic[4];  // "RTPS"
    u8 version_major;
    u8 version_minor;
    u16 vendor_id;
    u32 guid_prefix[3];
    // 后续是子消息
} Dds_Rtps_Header_t;

#endif
