/*******************************************************************************
 *  INTEL CONFIDENTIAL
 *
 *  Copyright (c) 2021 Intel Corporation
 *  All Rights Reserved.
 *
 *  This software and the related documents are Intel copyrighted materials,
 *  and your use of them is governed by the express license under which they
 *  were provided to you ("License"). Unless the License provides otherwise,
 *  you may not use, modify, copy, publish, distribute, disclose or transmit
 *  this software or the related documents without Intel's prior written
 *  permission.
 *
 *  This software and the related documents are provided as is, with no express
 *  or implied warranties, other than those that are expressly stated in the
 *  License.
 ******************************************************************************/

#ifndef _HEADERS_
#define _HEADERS_

typedef bit<48> mac_addr_t;
typedef bit<32> ipv4_addr_t;
typedef bit<128> ipv6_addr_t;
typedef bit<12> vlan_id_t;

typedef bit<16> ether_type_t;
const ether_type_t ETHERTYPE_IPV4 = 16w0x0800;
const ether_type_t ETHERTYPE_ARP = 16w0x0806;
const ether_type_t ETHERTYPE_IPV6 = 16w0x86dd;
const ether_type_t ETHERTYPE_VLAN = 16w0x8100;

typedef bit<8> ip_protocol_t;
const ip_protocol_t IP_PROTOCOLS_ICMP = 1;
const ip_protocol_t IP_PROTOCOLS_TCP = 6;
const ip_protocol_t IP_PROTOCOLS_UDP = 17;

typedef bit<8> bth_opcode_t;
const bth_opcode_t BTH_OPCODE_RDMA_WRITE_ONLY = 10;

header ethernet_h {
    mac_addr_t dst_addr;
    mac_addr_t src_addr;
    bit<16> ether_type;
}

header vlan_tag_h {
    bit<3> pcp;
    bit<1> cfi;
    vlan_id_t vid;
    bit<16> ether_type;
}

header mpls_h {
    bit<20> label;
    bit<3> exp;
    bit<1> bos;
    bit<8> ttl;
}

header ipv4_h {
    bit<4> version;
    bit<4> ihl;
    bit<8> diffserv;
    bit<16> total_len;
    bit<16> identification;
    bit<3> flags;
    bit<13> frag_offset;
    bit<8> ttl;
    bit<8> protocol;
    bit<16> hdr_checksum;
    ipv4_addr_t src_addr;
    ipv4_addr_t dst_addr;
}

header ipv6_h {
    bit<4> version;
    bit<8> traffic_class;
    bit<20> flow_label;
    bit<16> payload_len;
    bit<8> next_hdr;
    bit<8> hop_limit;
    ipv6_addr_t src_addr;
    ipv6_addr_t dst_addr;
}

header tcp_h {
    bit<16> src_port;
    bit<16> dst_port;
    bit<32> seq_no;
    bit<32> ack_no;
    bit<4> data_offset;
    bit<4> res;
    bit<8> flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgent_qptr;
}

header udp_h {
    bit<16> src_port;
    bit<16> dst_port;
    bit<16> hdr_length;
    bit<16> checksum;
}

header icmp_h {
    bit<8> type_;
    bit<8> code;
    bit<16> hdr_checksum;
}

// Address Resolution Protocol -- RFC 6747
header arp_h {
    bit<16> hw_type;
    bit<16> proto_type;
    bit<8> hw_addr_len;
    bit<8> proto_addr_len;
    bit<16> opcode;
    // ...
}

// Segment Routing Extension (SRH) -- IETFv7
header ipv6_srh_h {
    bit<8> next_hdr;
    bit<8> hdr_ext_len;
    bit<8> routing_type;
    bit<8> seg_left;
    bit<8> last_entry;
    bit<8> flags;
    bit<16> tag;
}

// VXLAN -- RFC 7348
header vxlan_h {
    bit<8> flags;
    bit<24> reserved;
    bit<24> vni;
    bit<8> reserved2;
}

// Generic Routing Encapsulation (GRE) -- RFC 1701
header gre_h {
    bit<1> C;
    bit<1> R;
    bit<1> K;
    bit<1> S;
    bit<1> s;
    bit<3> recurse;
    bit<5> flags;
    bit<3> version;
    bit<16> proto;
}

header bth_h {
    bit<8> opcode;
    bit<1> se;
    bit<1> mig_reg;
    bit<2> pad_count;
    bit<4> version;
    bit<16> p_key;
    bit<8> reserved_1;
    bit<24> qpn;
    bit<1> ack_req;
    bit<7> reserved_2;
    bit<24> psn;
}

@pa_no_overlay("egress", "hdr.reth.va")
@pa_no_overlay("egress", "hdr.reth.rkey")
@pa_no_overlay("egress", "hdr.reth.len")
header reth_h {
    bit<64> va;
    bit<32> rkey;
    bit<32> len;
}

header aeth_h {
    bit<8> syndrome;
    bit<24> msn;
}

header req_msg_base {
    bit<8> msg_type; // MSG_TYPE_REQ
    bit<8> req_type;
    bit<8> slice_id;
    bit<8> req_id;
    bit<16> client_id;
    bit<16> data_size;
}

header req_msg_data {
    bit<64> data;
}

header token_msg {
    bit<8> msg_type; // MSG_TYPE_TOKEN
    bit<8> slice_id;
    bit<8> server_id;
    bit<8> worker_id;
}

header resp_msg {
    bit<8> msg_type; // MSG_TYPE_RESP
    bit<8> resp_type;
    bit<8> slice_id;
    bit<8> resp_id;
    bit<16> client_id;
    bit<16> data_size;
}

header internal_h {
    bit<8> slice_id;
    bit<16> data_size;
    bit<32> buf_offset;
}

header telemetry_h {
    bit<32> queue_delay;
    int<16> queue_len;
}

struct header_t {
    internal_h internal;
    ethernet_h ethernet;
    vlan_tag_h vlan_tag;
    ipv4_h ipv4;
    ipv6_h ipv6;
    tcp_h tcp;
    udp_h udp;

    // RDMA
    bth_h bth;
    reth_h reth;
    aeth_h aeth;

    // RAIN
    req_msg_base req_base;
    telemetry_h telemetry;
    req_msg_data req_data;
    token_msg token;
    resp_msg resp;
}

struct empty_h_t {
}

struct empty_metadata_t {
}

#endif /* _HEADERS_ */
