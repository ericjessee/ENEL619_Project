from bof.layers.knx import *
from bof import BOFNetworkError, scapy_knx
from sys import argv
from threading import Thread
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

def basic_description_request(bof_test_obj):
    try:
        bof_test_obj.connect()
        pkt = KNXPacket(type=SID.description_request,
                        ip_address=bof_test_obj.knxnet.source_address,
                        port=bof_test_obj.knxnet.source_port)
        print(pkt)
        pkt.show2()
        response, _ = bof_test_obj.knxnet.sr(pkt)
        response.show2()
    except BOFNetworkError as bne:
        pass
    finally:
        bof_test_obj.knxnet.disconnect()

def prepare_group_write(bof_test_obj):
     # 1. Send a description_request first so Linux binds the UDP socket to an
    #    ephemeral port, populating knxnet.source_port before CONNECT_REQUEST.
    descreq = knx_messages.description_request(bof_test_obj.knxnet)
    descreq.show2()
    bof_test_obj.knxnet.sr(descreq)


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

    return (knx_source_addr, channel)


def prepare_mgmt_con(bof_test_obj):
    mgmt_req = knx_messages.connect_request_management(bof_test_obj.knxnet)
    mgmt_req.scapy_pkt.control_endpoint.ip_address = bof_test_obj.src_ip
    mgmt_req.scapy_pkt.data_endpoint.ip_address = bof_test_obj.src_ip

    mgmt_rsp, _ = bof_test_obj.knxnet.sr(mgmt_req)
    mgmt_rsp.show2()

    response_data_block = mgmt_rsp.scapy_pkt.connection_response_data_block
    knx_source_addr = response_data_block.connection_data.knx_individual_address
    channel = mgmt_rsp.scapy_pkt.communication_channel_id
    return (knx_source_addr, channel)

def test_group_write(bof_test_obj, group_addr, value):
    if bof_test_obj.knxnet == None:
        #TODO probably try/catch clause
        bof_test_obj.connect()
    channel = None

    #gemini helped with the following...
    try:
        knx_source_addr, channel  = prepare_group_write(bof_test_obj)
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

done = False
def snd_loop(bof_test_obj, initial, fields, n_iterations, tunnel_req=False):
    global done
    # breakpoint()
    for mutated, field_name, val in initial.fuzz(iterations=n_iterations, include=fields):
        try:
            print(f"fuzzed packet: {str(mutated)}, field_name: {field_name}, fuzzed val: {val}")
            bof_test_obj.knxnet.send(mutated)
            # response_cnt += 1
            # rsp.show2()

        #lalala nested try/except because i'm lazy
        except BOFNetworkError as err:
            print(f"send_thread: {err}")
    done = True

def recv_loop(bof_test_obj, responses, recv_timeout=0.001, tunnel_ack=False):
    global done
    while not done:
        try:
            recv = bof_test_obj.knxnet.receive(timeout=recv_timeout)
            responses.append(recv)
            recv.show2()
        except BOFNetworkError as err:
            print(f"recv_thread: {err}")

def threaded_fuzz(bof_test_obj, initial, fields, n_iterations=10):
    global done
    done = False
    responses = []
    snd_thread = Thread(target=snd_loop, args=(bof_test_obj, initial, fields, n_iterations))
    recv_thread = Thread(target=recv_loop, args=(bof_test_obj, responses))

    snd_thread.start()
    recv_thread.start()

    snd_thread.join()
    recv_thread.join()
    print(f"response_cnt: {len(responses)}")
    done=True

#based on listing 5 from [3]
def basic_fuzz(bof_test_obj, n_iterations=10, timeout=0.5):
    if bof_test_obj.knxnet == None:
        #TODO probably try/catch clause
        bof_test_obj.connect()

    channel = 0
    try:
        # knx_source_addr, channel  = prepare_group_write(bof_test_obj)
        descreq = knx_messages.description_request(bof_test_obj.knxnet)
        descreq.show2()
        descresp, _ = bof_test_obj.knxnet.sr(descreq)
        descresp.show2()

        knx_source_addr, channel = prepare_mgmt_con(bof_test_obj)


        # response_data_block = mgmt_rsp.scapy_pkt.connection_response_data_block
        # knx_source_addr = response_data_block.connection_data.knx_individual_address



        #from https://github.com/secdev/scapy/blob/master/scapy/contrib/knx.py- 0 = DEVICE, 12 = PID_MANUFACTURER_ID
        #why the heck do these methods not take the enumerated string? (or maybe they do and i am dumb)
        propread = knx_messages.cemi_property_read(object_type = 0, property_id = 12)
        # propread = knx_messages.cemi_property_read(object_type="DEVICE", property_id="PID_MANUFACTURER_ID")
        initial = knx_messages.configuration_request(channel=channel, cemi=propread)
        # fields = list(propread.cemi_data.fields.keys())
        # breakpoint()
        #send one version of the normal packet first
        print("|---sent one normal packet, received ack---|")
        ack, _ = bof_test_obj.knxnet.sr(initial)
        ack.show2()
        # breakpoint()

        fields = ["object_type", "object_instance", "property_id", "number_of_elements", "start_index"]
        print(f"fields: {fields}")
        bad_resps = []
        sequence_counter = 0
        for mutated, field_name, val in initial.fuzz(iterations=n_iterations, include=fields):
            try:
                mutated.scapy_pkt.sequence_counter = sequence_counter % 256
                mutated.scapy_pkt.communication_channel_id = channel
                print(f"fuzzed packet {sequence_counter}: {str(mutated)}, field_name: {field_name}, fuzzed val: {val}")
                bof_test_obj.knxnet.send(mutated)
                recv, _ = bof_test_obj.knxnet.receive(timeout=timeout)
                # breakpoint()
                if recv.type == "CONFIGURATION_REQUEST":
                    config_ack = knx_messages.configuration_ack(channel=channel)
                    recv.scapy_pkt.sequence_counter = sequence_counter % 256
                    bof_test_obj.knxnet.send(config_ack)
                elif recv.type == "CONFIGURATION_ACK":
                    # print("got ack?")
                    pass
                elif recv.type == "DISCONNECT_REQUEST":
                    mutated.show2()
                    recv.show2()
                    bad_resps.append((mutated, recv, field_name, val))
                    print("forced disconnect")
                    break
                    #ack the disconnect to free up the channel again
                    # disco_req = knx_messages.disconnect_request(bof_test_obj.knxnet, channel)
                    # disco_req.ip_address = bof_test_obj.src_ip
                    # bof_test_obj.knxnet.send(disco_req)
                    # print("forced disconnect. re-opening connection...")
                    # channel = prepare_mgmt_con(bof_test_obj)
                    # sequence_counter = 0
                else:
                    print("unexpected resp")
                    bad_resps.append((mutated, recv, field_name, val))
                    mutated.show2()
                    recv.show2()

                # if recv.scapy_pkt.status.value ==
                # responses.append((recv, mutated))
                # recv.show2()

            #lalala nested try/except because i'm lazy
            except BOFNetworkError as err:
                print(f"mutate loop: {err}")
            sequence_counter = (sequence_counter + 1)
            n_iterations = n_iterations - sequence_counter
        print(f"got {len(bad_resps)} bad resps:")
        print(bad_resps)

    except BOFNetworkError as err:
        print(err)
    finally:
        # 6. Close the tunneling channel so KNX Virtual frees the slot
        if channel is not None:
            disco_req = knx_messages.disconnect_request(bof_test_obj.knxnet, channel)
            disco_req.ip_address = bof_test_obj.src_ip
            bof_test_obj.knxnet.send(disco_req)
        bof_test_obj.knxnet.disconnect()

def basic_fuzz_threaded(bof_test_obj, n_iterations=10):
    if bof_test_obj.knxnet == None:
        #TODO probably try/catch clause
        bof_test_obj.connect()

    try:
        # 1. Send a description_request first so Linux binds the UDP socket to an
        #    ephemeral port, populating knxnet.source_port before CONNECT_REQUEST.
        descreq = knx_messages.description_request(bof_test_obj.knxnet)
        descreq.show2()
        bof_test_obj.knxnet.sr(descreq)


        #from https://github.com/secdev/scapy/blob/master/scapy/contrib/knx.py- 0 = DEVICE, 12 = PID_MANUFACTURER_ID
        #why the heck do these methods not take the enumerated string? (or maybe they do and i am dumb)
        propread = knx_messages.cemi_property_read(object_type = 0, property_id = 12)
        # propread = knx_messages.cemi_property_read(object_type="DEVICE", property_id="PID_MANUFACTURER_ID")
        initial = knx_messages.configuration_request(channel=1, cemi=propread)
        # fields = list(propread.cemi_data.fields.keys())
        # breakpoint()
        fields = ["object_type", "object_instance", "property_id", "number_of_elements", "start_index"]
        print(f"fields: {fields}")
        threaded_fuzz(bof_test_obj, initial, fields, n_iterations)

    except BOFNetworkError as err:
        print(err)


def fuzz_write_cmd(bof_test_obj, group_addr, value, n_iterations=10, timeout=0.1):
    if bof_test_obj.knxnet == None:
        #TODO probably try/catch clause
        bof_test_obj.connect()
    channel = None
    resp_cnt = 0

    try:
        knx_source_addr, channel = prepare_group_write(bof_test_obj)

        # 4. Build cEMI payload and send TUNNELING_REQUEST
        cemi = knx_messages.cemi_group_write(group_addr, value, knx_source_addr)
        tun_req = knx_messages.tunneling_request(channel, 0, cemi)
        # breakpoint()
        # fields = "value"
        # fields = ["acpi", "data", "value"]
        fields = ["acpi", "value", "reserved", "data"]
        # fields = fields + ["source_address", "destination_address"]
        # fields = fields + ["additional_information", "frame_type"]
        # fields = fields + ["extended_frame_format", "packet_type"]
        # print(f"fields: {fields}")
        #send one good command first
        tun_req.show2()
        # breakpoint()
        ack, _ = bof_test_obj.knxnet.sr(tun_req)
        ack.show2()
        # 5. Receive L_DATA.con confirmation from KNX Virtual and send TUNNELING_ACK
        response, _ = bof_test_obj.knxnet.receive(timeout=timeout)
        # response.show2()
        bof_test_obj.knxnet.send(knx_messages.tunneling_ack(channel, response.sequence_counter))
        # breakpoint()
        resp_cnt = 0
        sequence_counter = 1
        bad_resps = []
        for mutated, field_name, val in tun_req.fuzz(iterations=n_iterations, include=fields):
        # for i in range(n_iterations):
        #     field_name = ""
        #     val = ""
        #     mutated = tun_req
            try:
                mutated.scapy_pkt.sequence_counter = sequence_counter % 256
                # mutated.show2()
                print(f"fuzzed packet {sequence_counter}: {str(mutated)}, field_name: {field_name}, fuzzed val: {val}")
                ack, _ = bof_test_obj.knxnet.sr(mutated)
                # ack.show2()
                # 5. Receive L_DATA.con confirmation from KNX Virtual and send TUNNELING_ACK
                response, _ = bof_test_obj.knxnet.receive(timeout=timeout)
                # response.show2()
                # breakpoint()
                #message code 46 = LData.req
                if response.type != "TUNNELING_REQUEST" or response.message_code != 46:
                    print("got bad resp")
                    response.show2()
                    bad_resps.append((mutated, response, field_name, val))
                bof_test_obj.knxnet.send(knx_messages.tunneling_ack(channel, response.sequence_counter))
                # resp_cnt += 1
                sequence_counter += 1
            except BOFNetworkError as err:
                bad_resps.append((mutated, None, field_name, val))
                print(f"fuzz loop KNX error: {err}")

    except BOFNetworkError as err:
        print(f"KNX error: {err}")
    finally:
        # 6. Close the tunneling channel so KNX Virtual frees the slot
        print(f"got {len(bad_resps)} bad resps")
        print(bad_resps)
        if channel is not None:
            disco_req = knx_messages.disconnect_request(bof_test_obj.knxnet, channel)
            disco_req.ip_address = bof_test_obj.src_ip
            bof_test_obj.knxnet.send(disco_req)
        bof_test_obj.knxnet.disconnect()

def cemi_device_desc(bof_test_obj, dest_addr, n_iterations=10, timeout=0.5):
    if bof_test_obj.knxnet == None:
        #TODO probably try/catch clause
        bof_test_obj.connect()

    channel = 0
    try:
        sequence_counter = 0
        knx_source_addr, channel = prepare_group_write(bof_test_obj)

        desc_read = knx_messages.cemi_dev_descr_read(knx_indiv_addr=dest_addr, seq_num=0, knx_source=knx_source_addr)
        desc_read.cemi_data.sequence_type = 0
        tun_req = knx_messages.tunneling_request(channel=channel, sequence_counter=0, cemi=desc_read)

        ack, _ = bof_test_obj.knxnet.sr(tun_req)
        # breakpoint()
        response, _ = bof_test_obj.knxnet.receive(timeout=timeout)
        response.show2()
        # breakpoint()
        bof_test_obj.knxnet.send(knx_messages.tunneling_ack(channel, response.sequence_counter))
        response2, _ = bof_test_obj.knxnet.receive(timeout=timeout)
        response2.show2()
        bof_test_obj.knxnet.send(knx_messages.tunneling_ack(channel, response2.sequence_counter))
        # breakpoint()
        sequence_counter += 1
        exclude_list = ["sequence_type", "additional_information", "packet_type", "communication_channel_id"]
        include_list = ["reserved", "data"]

        for mutated, field_name, val in tun_req.fuzz(iterations=n_iterations, include=include_list):
            try:
                print(f"fuzzed packet {sequence_counter}: {str(mutated)}, field_name: {field_name}, fuzzed val: {val}")
                #ideally we only mutate the cemi fields so that the message still gets tunneled
                mutated.scapy_pkt.sequence_counter = sequence_counter % 256
                mutated.scapy_pkt.seqence_type = 0
                ack, _ = bof_test_obj.knxnet.sr(mutated)
                response, _ = bof_test_obj.knxnet.receive(timeout=timeout)
                # response.show2()
                bof_test_obj.knxnet.send(knx_messages.tunneling_ack(channel, response.sequence_counter))
                response2, _ = bof_test_obj.knxnet.receive(timeout=timeout)
                # response2.show2()
                bof_test_obj.knxnet.send(knx_messages.tunneling_ack(channel, response2.sequence_counter))
                sequence_counter += 1
            except BOFNetworkError as err:
                print(f"KNX error: {err}")

    except BOFNetworkError as err:
        print(f"KNX error: {err}")
    finally:
        # 6. Close the tunneling channel so KNX Virtual frees the slot
        if channel is not None:
            disco_req = knx_messages.disconnect_request(bof_test_obj.knxnet, channel)
            disco_req.ip_address = bof_test_obj.src_ip
            bof_test_obj.knxnet.send(disco_req)
        bof_test_obj.knxnet.disconnect()


def cemi_prop_read(bof_test_obj, dest_addr, n_iterations=10, timeout=0.1):
    print("UNIMP")
    exit()

if __name__ == "__main__":
    if len(argv) == 6:
        ACTION = argv[1]
        INTERFACE_IP_ADDR = argv[2]
        KNX_GROUP_ADDR = argv[3]
        VALUE = argv[4]
        ITERATIONS = int(argv[5])
    else:
        print("usage: python3 bof_test.py [ACTION] [INTERFACE_IP_ADDR], [KNX_(group/device)_ADDR], [(value/prop id)], [N_ITERATIONS]")
        print("actions: basic_write, basic_description_request, basic_fuzz, basic_fuzz_threaded, fuzzed_write", "cemi_device_desc", "cemi_prop_read")
        exit()

    SRC_IP = "10.42.0.1" #for phys
    # SRC_IP = "192.168.56.1" #for kv
    test_obj = BofTestObj(tgt_ip=INTERFACE_IP_ADDR, src_ip = SRC_IP, tgt_port = 3671)
    test_obj.connect()
    if ACTION == "basic_write":
        test_group_write(test_obj, group_addr=KNX_GROUP_ADDR, value=VALUE)
    elif ACTION == "basic_fuzz":
        basic_fuzz(test_obj, ITERATIONS)
    elif ACTION == "basic_fuzz_threaded":
        basic_fuzz_threaded(test_obj, ITERATIONS)
    elif ACTION == "basic_description_request":
        basic_description_request(test_obj)
    elif ACTION == "fuzzed_write":
        fuzz_write_cmd(test_obj, group_addr=KNX_GROUP_ADDR, value=VALUE, n_iterations=ITERATIONS)
    elif ACTION == "cemi_device_desc":
        cemi_device_desc(test_obj, dest_addr=KNX_GROUP_ADDR, n_iterations=ITERATIONS)
    elif ACTION == "cemi_prop_read":
        cemi_prop_read(test_obj, dest_addr=KNX_GROUP_ADDR, property=VALUE, n_iterations=ITERATIONS)
    else:
        print("unrecognized action!")
