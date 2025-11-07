#ifndef _DEFINE_
#define _DEFINE_

#define MAX_SLICE_NUM 8
#define MAX_SERVER_NUM 16
#define MAX_NODE_NUM (MAX_SLICE_NUM * MAX_SERVER_NUM)

#define DP_UDP_SRC_PORT 2025
#define MGID_BASE 100

const bit<8> MSG_TYPE_REQ = 1;
const bit<8> MSG_TYPE_TOKEN = 2;
const bit<8> MSG_TYPE_RESP = 3;

typedef bit<1> bool_t;
const bool_t SUCCESS = 1;
const bool_t FAILURE = 0;

typedef bit<32> qptr_t;
struct qptr_pair_t {
    qptr_t head;
    qptr_t tail;
}

#endif /* _DEFINE_ */
