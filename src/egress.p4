#ifndef _EGRESS_
#define _EGRESS_

// =============================================================================
// EGRESS METADATA DEFINITION
// =============================================================================

struct eg_md_t {
    bit<64> rdma_buf_base;          // Base address of RDMA buffer
    bit<64> rdma_buf_offset;        // Address offset of RDMA buffer
    bit<32> node_qpn;               // Queue Pair Number for RDMA
    bit<32> node_rkey;              // Remote Key for RDMA
    bit<32> node_psn;               // Packet Sequence Number for RDMA
    bit<16> node_id;                // Composite node ID: [slice_id, server_id]

    // from internal header
    bit<8>  slice_id;
    bit<16> data_size;
    bit<32> buf_offset;
}

// =============================================================================
// EGRESS PARSER
// =============================================================================

parser SwitchEgressParser(
    packet_in pkt,
    out header_t hdr,
    out eg_md_t eg_md,
    out egress_intrinsic_metadata_t eg_intr_md)
{
    TofinoEgressParser() tofino_parser;

    state start {
        tofino_parser.apply(pkt, eg_intr_md);
        transition parse_internal;
    }

    state parse_internal {
        pkt.extract(hdr.internal);
        eg_md.slice_id = hdr.internal.slice_id;
        eg_md.data_size = hdr.internal.data_size;
        eg_md.buf_offset = hdr.internal.buf_offset;
        transition parse_ethernet;
    }

    state parse_ethernet {
        pkt.extract(hdr.ethernet);
        transition parse_ipv4;
    }

    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition parse_udp;
    }

    state parse_udp {
        pkt.extract(hdr.udp);
        transition accept;
    }
}

// =============================================================================
// EGRESS CONTROL
// =============================================================================

control SwitchEgress(
    inout header_t hdr,
    inout eg_md_t eg_md,
    in egress_intrinsic_metadata_t eg_intr_md,
    in egress_intrinsic_metadata_from_parser_t eg_intr_from_prsr,
    inout egress_intrinsic_metadata_for_deparser_t eg_intr_md_for_dprsr,
    inout egress_intrinsic_metadata_for_output_port_t eg_intr_md_for_oport)
{
    action set_net_address(mac_addr_t mac, ipv4_addr_t ip) {
        hdr.ethernet.dst_addr = mac;
        hdr.ipv4.dst_addr = ip;
        hdr.ipv4.src_addr = ip; // self-connected QP
    }

    table net_address_manager {
        key = {
            eg_intr_md.egress_port : exact;
        }
        actions = {
            set_net_address;
        }
        const entries = {
            (0) : set_net_address((mac_addr_t)0x0C42A100A1BC,(ipv4_addr_t)0x0A000001);
            (8) : set_net_address((mac_addr_t)0x1C34DA75A862,(ipv4_addr_t)0x0A000002);
            (16) : set_net_address((mac_addr_t)0x1C34DA556CA4,(ipv4_addr_t)0x0A000003);
            (24) : set_net_address((mac_addr_t)0x08C0EBDB9D26,(ipv4_addr_t)0x0A000004);
        }
    }

    // =========================================================================
    // PACKET SEQUENCE NUMBER (PSN) MANAGEMENT
    // =========================================================================
    
    // Per-node PSN counter for RDMA reliability
    // Each node has its own monotonically increasing sequence number
    Register<bit<32>, bit<16>>(1 << 16, 0) node_psn;
    
    RegisterAction<bit<32>, bit<16>, bit<32>>(node_psn) advance_node_psn = {
        void apply(inout bit<32> val, out bit<32> rv) {
            rv = val;                           // Return current PSN
            val = val + (bit<32>)1;            // Increment for next packet
        }
    };

    // =========================================================================
    // NODE CONFIGURATION TABLES (Control Plane Managed)
    // =========================================================================
    
    // Queue Pair Number (QPN) lookup for each node
    action get_node_qpn(bit<32> qpn) {
        eg_md.node_qpn = qpn;
    }
    
    table node_qpn_manager {
        key = {
            eg_md.node_id : exact;
        }
        actions = {
            get_node_qpn;
        }
        size = MAX_NODE_NUM;
    }

    // Remote Key (RKEY) lookup for each node
    action get_node_rkey(bit<32> rkey) {
        eg_md.node_rkey = rkey;
    }
    
    table node_rkey_manager {
        key = {
            eg_md.node_id : exact;
        }
        actions = {
            get_node_rkey;
        }
        size = MAX_NODE_NUM;
    }

    // RDMA buffer base address lookup for each node
    action get_node_buf_base(bit<64> buf_base) {
        eg_md.rdma_buf_base = buf_base;
    }
    
    table node_buf_base_manager {
        key = {
            eg_md.node_id : exact;
        }
        actions = {
            get_node_buf_base;
        }
        size = MAX_NODE_NUM;
    }

    // =========================================================================
    // RDMA HEADER CONSTRUCTION ACTIONS
    // =========================================================================
    
    // Extract node_id from bridged metadata and egress port
    // node_id = [slice_id | server_id]
    //   - slice_id: from bridged req_base.msg_type field
    //   - server_id: from egress_port (static port-to-server mapping)
    action get_node_id() {
        eg_md.node_id[15:8] = eg_md.slice_id;            // Upper 8 bits: slice_id
        eg_md.node_id[7:0] = (bit<8>)eg_intr_md.egress_port;   // Lower 8 bits: server_id
    }

    // Construct Base Transport Header (BTH) for RDMA WRITE ONLY
    action set_bth_hdr() {
        hdr.bth.setValid();
        
        // RDMA opcode and flags
        hdr.bth.opcode = BTH_OPCODE_RDMA_WRITE_ONLY;
        hdr.bth.se = 1w0;                       // Solicited Event: disabled
        hdr.bth.mig_reg = 1w0;                  // Migration: disabled
        hdr.bth.pad_count = 2w0;                // No padding
        hdr.bth.version = 4w0;                  // Transport header version
        
        // Connection parameters
        hdr.bth.p_key = 16w0xFFFF;              // Partition key (default)
        hdr.bth.reserved_1 = 8w0;
        hdr.bth.qpn = eg_md.node_qpn[23:0];    // Destination Queue Pair Number
        
        // Reliability and sequencing
        hdr.bth.ack_req = 1w0;                  // ACK not required
        hdr.bth.reserved_2 = 7w0;
        hdr.bth.psn = eg_md.node_psn[23:0];    // Packet Sequence Number
    }

    // Construct RDMA Extended Transport Header (RETH) for WRITE
    action set_reth_hdr() {
        hdr.reth.setValid(); 
        hdr.reth.va = eg_md.rdma_buf_base + eg_md.rdma_buf_offset;
        hdr.reth.rkey = eg_md.node_rkey;
        hdr.reth.len = (bit<32>)eg_md.data_size;
    }

    // =========================================================================
    // MAIN APPLY BLOCK
    // =========================================================================
    
    apply {
        hdr.internal.setInvalid();
    
        // Extract node_id from bridged metadata
        get_node_id();
        
        // Lookup RDMA connection parameters for target node
        node_qpn_manager.apply();           // Set eg_md.qpn
        node_rkey_manager.apply();          // Set eg_md.rkey
        node_buf_base_manager.apply();      // Set eg_md.rdma_buf_base
        
        // Get and advance packet sequence number
        eg_md.node_psn = advance_node_psn.execute(eg_md.node_id);

        // Get RDMA buffer offset
        eg_md.rdma_buf_offset[63:32] = 0;
        eg_md.rdma_buf_offset[31:0] = eg_md.buf_offset;
        
        // Transform request packet into RDMA WRITE
        // Construct RDMA headers (BTH + RETH) and remove request header
        net_address_manager.apply();
        hdr.ipv4.total_len = hdr.ipv4.total_len + 20;
        hdr.udp.hdr_length = hdr.udp.hdr_length + 20;
        hdr.udp.dst_port = 4791;
        set_bth_hdr();
        set_reth_hdr();
    }
}

// =============================================================================
// EGRESS DEPARSER
// =============================================================================

control SwitchEgressDeparser(
    packet_out pkt,
    inout header_t hdr,
    in eg_md_t eg_md,
    in egress_intrinsic_metadata_for_deparser_t eg_intr_dprsr_md)
{
    Checksum() ipv4_checksum;
    apply {
        hdr.ipv4.hdr_checksum = ipv4_checksum.update({
            hdr.ipv4.version,
            hdr.ipv4.ihl,
            hdr.ipv4.diffserv,
            hdr.ipv4.total_len,
            hdr.ipv4.identification,
            hdr.ipv4.flags,
            hdr.ipv4.frag_offset,
            hdr.ipv4.ttl,
            hdr.ipv4.protocol,
            hdr.ipv4.src_addr,
            hdr.ipv4.dst_addr});       
        pkt.emit(hdr);
    }
}

#endif /* _EGRESS_ */
