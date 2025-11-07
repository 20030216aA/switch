#ifndef _INGRESS_
#define _INGRESS_

// =============================================================================
// INGRESS METADATA DEFINITION
// =============================================================================

struct ig_md_t {
    bool_t try_status;              // Success/failure status for token operations
    qptr_t qptr;                    // Queue pointer (includes slice_id in upper bits)
    bit<8> slice_id;                // Current slice ID
    bit<8> token_server_id;         // Server ID from token
    bit<8> token_worker_id;         // Worker ID from token
    bit<8> req_msg_type;            // Message type (for PHV optimization)
    bit<8> req_req_type;            // Type of request
    bit<8> req_slice_id;            // Which slice the data will be WRITEd to (0xFF for non-RDMA) 
    bit<8> req_req_id;              // Request ID
    bit<16> req_client_id;          // Client ID
    bit<16> req_data_size;          // Request data size
    bit<64> req_data;               // Request data (8 bytes max inline)
    bit<32> req_enq_ts;             // Timestamp for queue delay measurement
    bit<32> rdma_buf_offset;        // RDMA buffer offset for large requests
    int<16> nr_token;               // Number of tokens before this packet
}

// =============================================================================
// INGRESS PARSER
// =============================================================================

parser SwitchIngressParser(
    packet_in pkt,
    out header_t hdr,
    out ig_md_t ig_md,
    out ingress_intrinsic_metadata_t ig_intr_md)
{
    TofinoIngressParser() tofino_parser;

    state start {
        tofino_parser.apply(pkt, ig_intr_md);
        transition parse_ethernet;
    }

    state parse_ethernet {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            ETHERTYPE_IPV4: parse_ipv4;
            default: reject;
        }
    }

    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            IP_PROTOCOLS_UDP: parse_udp;
            default: reject;
        }
    }

    state parse_udp {
        pkt.extract(hdr.udp);
        transition select(hdr.udp.src_port) {
            DP_UDP_SRC_PORT: parse_rain;
            default: reject;
        }
    }

    state parse_rain {
        bit<8> msg_type = pkt.lookahead<bit<8>>();
        transition select(msg_type) {
            MSG_TYPE_REQ: parse_req;
            MSG_TYPE_TOKEN: parse_token;
            MSG_TYPE_RESP: parse_resp;
            default: reject;
        }
    }

    state parse_req {
        pkt.extract(hdr.req_base);
        pkt.extract(hdr.req_data);
        transition accept;
    }

    state parse_token {
        pkt.extract(hdr.token);
        transition accept;
    }

    state parse_resp {
        pkt.extract(hdr.resp);
        transition accept;
    }
}

// =============================================================================
// INGRESS CONTROL
// =============================================================================

control SwitchIngress(
    inout header_t hdr,
    inout ig_md_t ig_md,
    in ingress_intrinsic_metadata_t ig_intr_md,
    in ingress_intrinsic_metadata_from_parser_t ig_prsr_md,
    inout ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md,
    inout ingress_intrinsic_metadata_for_tm_t ig_tm_md)
{
    // =========================================================================
    // BASIC ACTIONS
    // =========================================================================
    
    action bypass_egress() {
        ig_tm_md.bypass_egress = 1w1;
    }

    action set_egress_port(PortId_t port_id) {
        ig_tm_md.ucast_egress_port = port_id;
    }

    action drop() {
        ig_dprsr_md.drop_ctl = 0x1;
    }

    // =========================================================================
    // ROUTING ACTIONS
    // =========================================================================

    // Steer flow to specific machine (static mapping from machine_id to dev_port)
    action steer_to_machine(bit<8> machine_id) {
        ig_tm_md.ucast_egress_port = (PortId_t)machine_id;
    }

    // Steer flow to specific queue (static mapping from queue_id to dst_port)
    action steer_to_queue(bit<8> queue_id) {
        hdr.udp.dst_port = (bit<16>)queue_id;
    }

    // Multicast to all servers in a slice (static mapping from slice_id to multicast group)
    action multicast_to_slice(bit<8> slice_id) {
        ig_tm_md.mcast_grp_a = (bit<16>)slice_id + MGID_BASE;
        ig_tm_md.ucast_egress_port = (PortId_t)0x1FF;
    }

    // =========================================================================
    // SLICE SELECTOR TABLE
    // =========================================================================

    // Map request type to slice_id
    action get_slice_id(bit<8> slice_id) {
        ig_md.slice_id = slice_id;
    }

    table slice_selector {
        key = {
            hdr.req_base.req_type : exact;
        }
        actions = {
            get_slice_id;
            @defaultonly drop;
        }
        const default_action = drop();
        size = MAX_SLICE_NUM;
    }

    // =========================================================================
    // TOKEN MANAGEMENT (per-slice token counter)
    // =========================================================================
    
    // Tracks remaining tokens: positive = tokens available, negative = requests queued
    Register<int<16>, bit<8>>(MAX_SLICE_NUM, 0) token_nums;
    
    // Try to enqueue a token (increment counter)
    // Returns number of tokens before enqueue
    RegisterAction<int<16>, bit<8>, int<16>>(token_nums) try_enq_token = {
        void apply(inout int<16> val, out int<16> rv) {
            rv = val;
            val = val + (int<16>)1;
        }
    };
    
    // Try to dequeue a token (decrement counter)
    // Returns SUCCESS if counter was > 0 (tokens available)
    RegisterAction<int<16>, bit<8>, bool_t>(token_nums) try_deq_token = {
        void apply(inout int<16> val, out bool_t rv) {
            rv = (val > (int<16>)0) ? SUCCESS : FAILURE;
            val = val - (int<16>)1;
        }
    };

    // =========================================================================
    // REQUEST QUEUE - REQUEST TYPE (8-bit)
    // =========================================================================
    
    Register<bit<8>, qptr_t>(1 << 17, 0) req_types;
    
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_types) enq_req_type = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_req_type; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_types) deq_req_type = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };


    // =========================================================================
    // REQUEST QUEUE - SLICE ID (8-bit)
    // =========================================================================

    Register<bit<8>, qptr_t>(1 << 17, 0xFF) req_slice_ids;
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_slice_ids) enq_req_slice_id = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_slice_id; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_slice_ids) deq_req_slice_id = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };

    // =========================================================================
    // REQUEST QUEUE - REQUEST ID (16-bit)
    // =========================================================================
    
    Register<bit<8>, qptr_t>(1 << 17, 0) req_ids;

    RegisterAction<bit<8>, qptr_t, bit<8>>(req_ids) enq_req_id = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_req_id; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_ids) deq_req_id = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };

    // =========================================================================
    // REQUEST QUEUE - CLIENT ID (16-bit)
    // =========================================================================
    
    Register<bit<8>, qptr_t>(1 << 17, 0) req_client_ids_p0;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_client_ids_p1;
    
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_client_ids_p0) enq_req_client_id_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_client_id[7:0]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_client_ids_p1) enq_req_client_id_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_client_id[15:8]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_client_ids_p0) deq_req_client_id_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_client_ids_p1) deq_req_client_id_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };

    // =========================================================================
    // REQUEST QUEUE - DATA SIZE (16-bit)
    // =========================================================================
    
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_sizes_p0;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_sizes_p1;
    
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_sizes_p0) enq_req_data_size_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data_size[7:0]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_sizes_p1) enq_req_data_size_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data_size[15:8]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_sizes_p0) deq_req_data_size_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_sizes_p1) deq_req_data_size_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };

    // =========================================================================
    // REQUEST QUEUE - TIMESTAMP (48-bit)
    // =========================================================================

    Register<bit<8>, qptr_t>(1 << 17, 0) req_timestamps_p0;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_timestamps_p1;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_timestamps_p2;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_timestamps_p3;

    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p0) enq_req_timestamp_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_enq_ts[7:0]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p1) enq_req_timestamp_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_enq_ts[15:8]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p2) enq_req_timestamp_p2 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_enq_ts[23:16]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p3) enq_req_timestamp_p3 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_enq_ts[31:24]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p0) deq_req_timestamp_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p1) deq_req_timestamp_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p2) deq_req_timestamp_p2 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_timestamps_p3) deq_req_timestamp_p3 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };

    // =========================================================================
    // REQUEST QUEUE REGISTERS (per-slice circular buffer)
    // Each 64-bit data field is split into 8 separate 8-bit registers
    // =========================================================================
    
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p0;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p1;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p2;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p3;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p4;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p5;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p6;
    Register<bit<8>, qptr_t>(1 << 17, 0) req_data_p7;
    
    // Enqueue operations for request data (8 bytes)
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p0) enq_req_data_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[7:0]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p1) enq_req_data_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[15:8]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p2) enq_req_data_p2 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[23:16]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p3) enq_req_data_p3 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[31:24]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p4) enq_req_data_p4 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[39:32]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p5) enq_req_data_p5 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[47:40]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p6) enq_req_data_p6 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[55:48]; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p7) enq_req_data_p7 = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.req_data[63:56]; }
    };
    
    // Dequeue operations for request data (8 bytes)
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p0) deq_req_data_p0 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p1) deq_req_data_p1 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p2) deq_req_data_p2 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p3) deq_req_data_p3 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p4) deq_req_data_p4 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p5) deq_req_data_p5 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p6) deq_req_data_p6 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(req_data_p7) deq_req_data_p7 = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };

    // =========================================================================
    // TOKEN QUEUE REGISTERS (per-slice circular buffer)
    // =========================================================================
    
    Register<bit<8>, qptr_t>(1 << 17, 0) token_server_ids;
    Register<bit<8>, qptr_t>(1 << 17, 0) token_worker_ids;
    
    RegisterAction<bit<8>, qptr_t, bit<8>>(token_server_ids) enq_token_server_id = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.token_server_id; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(token_server_ids) deq_token_server_id = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(token_worker_ids) enq_token_worker_id = {
        void apply(inout bit<8> val, out bit<8> rv) { val = ig_md.token_worker_id; }
    };
    RegisterAction<bit<8>, qptr_t, bit<8>>(token_worker_ids) deq_token_worker_id = {
        void apply(inout bit<8> val, out bit<8> rv) { rv = val; }
    };

    // =========================================================================
    // QUEUE POINTER MANAGEMENT
    // =========================================================================
    
    // Request queue pointers (head = enqueue, tail = dequeue)
    Register<qptr_pair_t, bit<8>>(MAX_SLICE_NUM, {0, 0}) req_qptrs;
    
    RegisterAction<qptr_pair_t, bit<8>, qptr_t>(req_qptrs) advance_req_head = {
        void apply(inout qptr_pair_t val, out qptr_t rv) {
            rv = val.head;
            val.head = val.head + (qptr_t)1;
        }
    };
    RegisterAction<qptr_pair_t, bit<8>, qptr_t>(req_qptrs) advance_req_tail = {
        void apply(inout qptr_pair_t val, out qptr_t rv) {
            rv = val.tail;
            val.tail = val.tail + (qptr_t)1;
        }
    };
    
    // Token queue pointers (head = enqueue, tail = dequeue)
    Register<qptr_pair_t, bit<8>>(MAX_SLICE_NUM, {0, 0}) token_qptrs;

    RegisterAction<qptr_pair_t, bit<8>, qptr_t>(token_qptrs) advance_token_head = {
        void apply(inout qptr_pair_t val, out qptr_t rv) {
            rv = val.head;
            val.head = val.head + (qptr_t)1;
        }
    };
    RegisterAction<qptr_pair_t, bit<8>, qptr_t>(token_qptrs) advance_token_tail = {
        void apply(inout qptr_pair_t val, out qptr_t rv) {
            rv = val.tail;
            val.tail = val.tail + (qptr_t)1;
        }
    };

    // =========================================================================
    // RDMA BUFFER MANAGEMENT
    // =========================================================================
    
    // Per-slice RDMA buffer offset allocator
    Register<bit<32>, bit<8>>(MAX_SLICE_NUM, 0) rdma_buf_offsets;
    
    RegisterAction<bit<32>, bit<8>, bit<32>>(rdma_buf_offsets) alloc_rdma_buf = {
        void apply(inout bit<32> val, out bit<32> rv) {
            rv = val;
            val = val + (bit<32>)hdr.req_base.data_size;
        }
    };

    action token_to_req() {
        hdr.token.setInvalid();
        hdr.req_base.setValid();
        hdr.telemetry.setValid();
        hdr.req_data.setValid();
        hdr.ipv4.total_len = hdr.ipv4.total_len + 16;
        hdr.udp.hdr_length = hdr.udp.hdr_length + 16;
    }


    // =========================================================================
    // MAIN APPLY BLOCK
    // =========================================================================
    
    apply {
        // ---------------------------------------------------------------------
        // REQUEST PROCESSING
        // ---------------------------------------------------------------------
        if (hdr.req_base.isValid()) {
            // Map request type to slice
            slice_selector.apply();
            
            // Try to get a token from the slice
            ig_md.try_status = try_deq_token.execute(ig_md.slice_id);
            
            if (ig_md.try_status == SUCCESS) {
                // TOKEN AVAILABLE: Forward request immediately to worker
                hdr.req_base.slice_id = 0xFF;   // Mark as non-queued request

                ig_md.qptr = 0;
                ig_md.qptr[13:0] = advance_token_tail.execute(ig_md.slice_id)[13:0];
                ig_md.qptr[16:14] = ig_md.slice_id[2:0];
                
                // Dequeue token information
                ig_md.token_server_id = deq_token_server_id.execute(ig_md.qptr);
                ig_md.token_worker_id = deq_token_worker_id.execute(ig_md.qptr);
                
                // Forward request to worker
                steer_to_machine(ig_md.token_server_id);
                steer_to_queue(ig_md.token_worker_id);
                bypass_egress();
            } else {
                // NO TOKEN: Enqueue request
                ig_md.qptr = 0;
                ig_md.qptr[13:0] = advance_req_head.execute(ig_md.slice_id)[13:0];
                ig_md.qptr[16:14] = ig_md.slice_id[2:0];
                
                // Copy request metadata
                ig_md.req_req_type = hdr.req_base.req_type;
                ig_md.req_slice_id = ig_md.slice_id;
                ig_md.req_req_id = hdr.req_base.req_id;
                ig_md.req_client_id = hdr.req_base.client_id;
                ig_md.req_data_size = hdr.req_base.data_size;
                ig_md.req_enq_ts = (bit<32>)(ig_intr_md.ingress_mac_tstamp >> 8); // 256ns resolution
                
                if (hdr.req_base.data_size == 8) {
                    // Small request: enqueue inline data
                    ig_md.req_data = hdr.req_data.data;
                    drop();
                } else {
                    // Large request: allocate RDMA buffer and multicast to servers
                    // TODO: is it suitable that each slice get 16MB RDMA buffer?
                    ig_md.rdma_buf_offset[31:24] = 0;
                    ig_md.rdma_buf_offset[23:0] = alloc_rdma_buf.execute(ig_md.slice_id)[23:0];
                    ig_md.req_data = (bit<64>)ig_md.rdma_buf_offset;
                    
                    // Bridge metadata to egress
                    hdr.req_base.setInvalid();
                    hdr.internal.setValid();
                    hdr.internal.slice_id = ig_md.slice_id;
                    hdr.internal.data_size = ig_md.req_data_size;
                    hdr.internal.buf_offset = ig_md.rdma_buf_offset;
                    
                    // Multicast to all servers in slice
                    multicast_to_slice(ig_md.slice_id);
                    // Should NOT bypass egress here
                }
                
                // Enqueue request to slice queue
                enq_req_type.execute(ig_md.qptr);
                enq_req_slice_id.execute(ig_md.qptr);
                enq_req_id.execute(ig_md.qptr);
                enq_req_client_id_p0.execute(ig_md.qptr);
                enq_req_client_id_p1.execute(ig_md.qptr);
                enq_req_data_size_p0.execute(ig_md.qptr);
                enq_req_data_size_p1.execute(ig_md.qptr);
                enq_req_timestamp_p0.execute(ig_md.qptr);
                enq_req_timestamp_p1.execute(ig_md.qptr);
                enq_req_timestamp_p2.execute(ig_md.qptr);
                enq_req_timestamp_p3.execute(ig_md.qptr);
                enq_req_data_p0.execute(ig_md.qptr);
                enq_req_data_p1.execute(ig_md.qptr);
                enq_req_data_p2.execute(ig_md.qptr);
                enq_req_data_p3.execute(ig_md.qptr);
                enq_req_data_p4.execute(ig_md.qptr);
                enq_req_data_p5.execute(ig_md.qptr);
                enq_req_data_p6.execute(ig_md.qptr);
                enq_req_data_p7.execute(ig_md.qptr);
            }
            
        // ---------------------------------------------------------------------
        // TOKEN PROCESSING
        // ---------------------------------------------------------------------
        } else if (hdr.token.isValid()) {
            // Extract token metadata
            ig_md.slice_id = hdr.token.slice_id;
            ig_md.token_server_id = hdr.token.server_id;
            ig_md.token_worker_id = hdr.token.worker_id;
            
            // Try to enqueue token
            ig_md.nr_token = try_enq_token.execute(ig_md.slice_id);
            
            if (ig_md.nr_token >= 0) {
                // NO PENDING REQUESTS: Enqueue token
                ig_md.qptr = 0;
                ig_md.qptr[13:0] = advance_token_head.execute(ig_md.slice_id)[13:0];
                ig_md.qptr[16:14] = ig_md.slice_id[2:0];
                
                enq_token_server_id.execute(ig_md.qptr);
                enq_token_worker_id.execute(ig_md.qptr);
                drop();
                
            } else {
                // PENDING REQUESTS: Match token with queued request
                ig_md.qptr = 0;
                ig_md.qptr[13:0] = advance_req_tail.execute(ig_md.slice_id)[13:0];
                ig_md.qptr[16:14] = ig_md.slice_id[2:0];
                
                // Dequeue request
                ig_md.req_msg_type = MSG_TYPE_REQ;
                ig_md.req_req_type = deq_req_type.execute(ig_md.qptr);
                ig_md.req_slice_id = deq_req_slice_id.execute(ig_md.qptr);
                ig_md.req_req_id = deq_req_id.execute(ig_md.qptr);
                ig_md.req_client_id[7:0] = deq_req_client_id_p0.execute(ig_md.qptr);
                ig_md.req_client_id[15:8] = deq_req_client_id_p1.execute(ig_md.qptr);
                ig_md.req_data_size[7:0] = deq_req_data_size_p0.execute(ig_md.qptr);
                ig_md.req_data_size[15:8] = deq_req_data_size_p1.execute(ig_md.qptr);
                ig_md.req_enq_ts[7:0] = deq_req_timestamp_p0.execute(ig_md.qptr);
                ig_md.req_enq_ts[15:8] = deq_req_timestamp_p1.execute(ig_md.qptr);
                ig_md.req_enq_ts[23:16] = deq_req_timestamp_p2.execute(ig_md.qptr);
                ig_md.req_enq_ts[31:24] = deq_req_timestamp_p3.execute(ig_md.qptr);
                ig_md.req_data[7:0] = deq_req_data_p0.execute(ig_md.qptr);
                ig_md.req_data[15:8] = deq_req_data_p1.execute(ig_md.qptr);
                ig_md.req_data[23:16] = deq_req_data_p2.execute(ig_md.qptr);
                ig_md.req_data[31:24] = deq_req_data_p3.execute(ig_md.qptr);
                ig_md.req_data[39:32] = deq_req_data_p4.execute(ig_md.qptr);
                ig_md.req_data[47:40] = deq_req_data_p5.execute(ig_md.qptr);
                ig_md.req_data[55:48] = deq_req_data_p6.execute(ig_md.qptr);
                ig_md.req_data[63:56] = deq_req_data_p7.execute(ig_md.qptr);

                // Transform token packet into request packet
                token_to_req();
                hdr.req_base.msg_type = ig_md.req_msg_type;
                hdr.req_base.req_type = ig_md.req_req_type;
                hdr.req_base.slice_id = ig_md.req_slice_id;
                hdr.req_base.req_id = ig_md.req_req_id;
                hdr.req_base.client_id = ig_md.req_client_id;
                hdr.req_base.data_size = ig_md.req_data_size;
                hdr.telemetry.queue_delay = (bit<32>)(ig_intr_md.ingress_mac_tstamp >> 8) - ig_md.req_enq_ts;
                hdr.telemetry.queue_len = -ig_md.nr_token; // Negative nr_token indicates queued requests
                hdr.req_data.data = ig_md.req_data;

                // Forward to worker
                steer_to_machine(ig_md.token_server_id);
                steer_to_queue(ig_md.token_worker_id);
                bypass_egress();
            }
            
        // ---------------------------------------------------------------------
        // RESPONSE PROCESSING
        // ---------------------------------------------------------------------
        } else {
            bit<8> machine_id = hdr.resp.client_id[15:8];
            bit<8> queue_id = hdr.resp.client_id[7:0];
            steer_to_machine(machine_id);
            steer_to_queue(queue_id);
            bypass_egress();
        }
    }
}

// =============================================================================
// INGRESS DEPARSER
// =============================================================================

control SwitchIngressDeparser(
    packet_out pkt,
    inout header_t hdr,
    in ig_md_t ig_md,
    in ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md)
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

#endif /* _INGRESS_ */
