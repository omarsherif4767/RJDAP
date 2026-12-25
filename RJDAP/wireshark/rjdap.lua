-- Wireshark decoder for RJDAP: shows message names, task IDs and attempts.
-- Use:  Wireshark -X lua_script:rjdap.lua capture.pcap      Filter example:  rjdap.task == 22
local p = Proto("rjdap", "RJDAP")
local names = { [1]="WORKER_JOIN", [2]="HEARTBEAT", [3]="TASK_DISPATCH", [4]="TASK_RESULT", [5]="ACK_RESULT",
                [6]="JOIN_ACCEPT", [7]="HEARTBEAT_ACK", [8]="JOB_COMPLETE", [9]="TASK_DISPATCH_FRAG" }
local f = p.fields
f.magic   = ProtoField.uint16("rjdap.magic", "Protocol_ID", base.HEX)
f.version = ProtoField.uint8("rjdap.version", "Version")
f.type    = ProtoField.uint8("rjdap.type", "Message_Type", base.HEX, names)
f.task    = ProtoField.uint32("rjdap.task", "Task_ID")
f.worker  = ProtoField.uint16("rjdap.worker", "Worker_ID")
f.attempt = ProtoField.uint16("rjdap.attempt", "Attempt_Num")
f.length  = ProtoField.uint16("rjdap.length", "Payload_Length")
f.crc     = ProtoField.uint32("rjdap.crc", "CRC32", base.HEX)
f.payload = ProtoField.bytes("rjdap.payload", "Payload")

function p.dissector(buf, pinfo, tree)
    if buf:len() < 18 or buf(0, 2):uint() ~= 0x524A then return 0 end
    pinfo.cols.protocol = "RJDAP"
    pinfo.cols.info = string.format("%s  Task=%d  Worker=%d  Attempt=%d", names[buf(3, 1):uint()] or "UNKNOWN",
                                    buf(4, 4):uint(), buf(8, 2):uint(), buf(10, 2):uint())
    local t = tree:add(p, buf(), "RJDAP")
    t:add(f.magic, buf(0, 2));   t:add(f.version, buf(2, 1));  t:add(f.type, buf(3, 1))
    t:add(f.task, buf(4, 4));    t:add(f.worker, buf(8, 2));   t:add(f.attempt, buf(10, 2))
    t:add(f.length, buf(12, 2)); t:add(f.crc, buf(14, 4))
    if buf:len() > 18 then t:add(f.payload, buf(18)) end
    return buf:len()
end
p:register_heuristic("udp", function(buf, pinfo, tree) return p.dissector(buf, pinfo, tree) > 0 end)
