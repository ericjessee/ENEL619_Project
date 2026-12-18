from bof.layers.knx import *
from bof import BOFNetworkError, scapy_knx
from sys import argv
# from dataclasses import dataclass

class BofTestObj:
    def __init__(self, tgt_ip, src_ip, tgt_port):
        self.tgt_ip = tgt_ip
        self.src_ip = src_ip
        self.tgt_port = tgt_port
        self.knxnet = None

    def connect(self):
        self.knxnet = KNXnet().connect(self.tgt_ip, self.tgt_port)

    def disconnect(self):
        print("unimp!")

def basic_description_request():
    try:
        knxnet = KNXnet().connect("192.168.56.101", 3671)
        pkt = KNXPacket(type=SID.description_request,
                        ip_address=knxnet.source_address,
                        port=knxnet.source_port)
        pkt.show2()
        response, _ = knxnet.sr(pkt)
        response.show2()
    except BOFNetworkError as bne:
        pass
    finally:
        knxnet.disconnect()

def test_group_write(bof_test_obj, group_addr, value):
    if bof_test_obj.knxnet == None:
        #TODO probably try/catch clause
        bof_test_obj.connect()
    channel = None

    try:
        # 1. Send a description_request first so Linux binds the UDP socket to an
        #    ephemeral port, populating knxnet.source_port before CONNECT_REQUEST.
        bof_test_obj.knxnet.sr(knx_messages.description_request(bof_test_obj.knxnet))

        # 2. Build and send tunneling CONNECT_REQUEST (ports are now non-zero)
        conn_req = knx_messages.connect_request_tunneling(bof_test_obj.knxnet)
        conn_req.scapy_pkt.control_endpoint.ip_address = bof_test_obj.src_ip
        conn_req.scapy_pkt.data_endpoint.ip_address = bof_test_obj.src_ip

        conn_resp, _ = bof_test_obj.knxnet.sr(conn_req)
        conn_resp.show2()

        # 3. Extract channel and assigned KNX individual address
        response_data_block = conn_resp.scapy_pkt.connection_response_data_block
        knx_source_addr = response_data_block.connection_data.knx_individual_address
        channel = conn_resp.scapy_pkt.communication_channel_id

        # 4. Build cEMI payload and send TUNNELING_REQUEST
        cemi = knx_messages.cemi_group_write(group_addr, value, knx_source_addr)
        tun_req = knx_messages.tunneling_request(channel, 0, cemi)
        ack, _ = bof_test_obj.knxnet.sr(tun_req)

        # 5. Receive L_DATA.con confirmation from KNX Virtual and send TUNNELING_ACK
        response, _ = bof_test_obj.knxnet.receive()
        response.show2()
        bof_test_obj.knxnet.send(knx_messages.tunneling_ack(channel, response.sequence_counter))

    except BOFNetworkError as err:
        print(f"KNX error: {err}")
    finally:
        # 6. Close the tunneling channel so KNX Virtual frees the slot
        if channel is not None:
            disco_req = knx_messages.disconnect_request(bof_test_obj.knxnet, channel)
            disco_req.ip_address = bof_test_obj.src_ip
            bof_test_obj.knxnet.send(disco_req)
        bof_test_obj.knxnet.disconnect()

def basic_fuzz(bof_test_obj):
    if bof_test_obj.knxnet == None:
        #TODO probably try/catch clause
        bof_test_obj.connect()
    base_pkt = knx_messages.description_request(bof_test_obj.knxnet)
    print(base_pkt)
    base_pkt.show2()


    for mutated_pkt in base_pkt.fuzz(iterations = 5, include=["destination_address"]):
        print(base_pkt)
        print(mutated_pkt[0])

        mutated_pkt[0].show2()


if __name__ == "__main__":
    if len(argv) == 5:
        ACTION = argv[1]
        INTERFACE_IP_ADDR = argv[2]
        KNX_GROUP_ADDR = argv[3]
        VALUE = argv[4]
    else:
        print("usage: python3 bof_test.py [ACTION] [INTERFACE_IP_ADDR], [KNX_GROUP_ADDR], [VALUE]")
        exit()

    test_obj = BofTestObj(tgt_ip=INTERFACE_IP_ADDR, src_ip = "192.168.56.1", tgt_port = 3671)
    test_obj.connect()
    if ACTION == "basic_write":
        test_group_write(test_obj, group_addr=KNX_GROUP_ADDR, value=VALUE)
    elif ACTION == "basic_fuzz":
        basic_fuzz(test_obj)
    else:
        print("unrecognized action!")
