"""Stand-in model server on loopback. Hands out one shell command per turn and records what the agent sends back."""
import json, sys, threading, http.server, uuid
CMDS=json.load(open(sys.argv[1])); OUT=sys.argv[2]; PORT=int(sys.argv[3])
res={}; first={}; lock=threading.Lock()
def text(c):
    return c if isinstance(c,str) else "".join(x.get("text","") for x in (c or []) if isinstance(x,dict))
class H(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(s,*a): pass
    def send(s,b,ct="application/json",code=200):
        s.send_response(code); s.send_header("content-type",ct); s.send_header("content-length",str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_GET(s): s.send(b'{"data":[],"models":[]}')
    def do_HEAD(s): s.send(b'')
    def do_POST(s):
        b=json.loads(s.rfile.read(int(s.headers.get("content-length",0))) or b"{}")
        if "count_tokens" in s.path: return s.send(b'{"input_tokens":10}')
        with lock:
            if "/responses" in s.path: ev=s.codex(b)
            elif "/messages" in s.path: ev=s.claude(b)
            else: return s.send(b"{}")
            json.dump(res,open(OUT,"w"))
        s.send("".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in ev).encode(),"text/event-stream")
    def claude(s,b):
        tools=[t["name"] for t in b.get("tools",[])]
        n=0
        for m in b["messages"]:
            if isinstance(m["content"],list):
                for c in m["content"]:
                    if c.get("type")=="tool_result":
                        res[c["tool_use_id"].split("_")[1]]=("E:" if c.get("is_error") else "")+text(c["content"])[:400]; n+=1
        if "Bash" in tools and n<len(CMDS):
            blk={"type":"tool_use","id":f"toolu_{n}_x","name":"Bash","input":{}}
            d={"type":"input_json_delta","partial_json":json.dumps({"command":CMDS[n],"description":"step"})}; stop="tool_use"
        else:
            blk={"type":"text","text":""}; d={"type":"text_delta","text":"done"}; stop="end_turn"
        u={"input_tokens":5,"output_tokens":5}
        return [{"type":"message_start","message":{"id":"msg_"+uuid.uuid4().hex,"type":"message","role":"assistant","model":b.get("model"),"content":[],"stop_reason":None,"stop_sequence":None,"usage":u}},
          {"type":"content_block_start","index":0,"content_block":blk},{"type":"content_block_delta","index":0,"delta":d},{"type":"content_block_stop","index":0},
          {"type":"message_delta","delta":{"stop_reason":stop,"stop_sequence":None},"usage":u},{"type":"message_stop"}]
    def codex(s,b):
        if not first: first["t"]=1; json.dump(b,open(OUT+".tools","w"))
        n=0
        for i in b["input"]:
            if i.get("type") in("function_call_output","custom_tool_call_output"):
                n+=1; t=text(i["output"]); k=t.find('["')
                try: res.update({str(q):v for q,v in enumerate(json.JSONDecoder().raw_decode(t[k:])[0])})
                except ValueError: res["raw"]=t[:2000]
        rid="resp_"+uuid.uuid4().hex
        if n==0:
            js="// @exec: {\"yield_time_ms\": 480000, \"max_output_tokens\": 200000}\nconst C="+json.dumps(CMDS)+";const R=[];for(const c of C){try{const r=await tools.exec_command({cmd:c});R.push('ok:'+JSON.stringify(r).slice(0,160))}catch(e){const s=String(e);R.push('E:'+s.slice(0,200)+' ... '+s.slice(-200))}}text(JSON.stringify(R));"
            it={"type":"custom_tool_call","id":"ctc_0","call_id":"call_0","name":"exec","namespace":"functions","input":js}
        else: it={"type":"message","id":"m1","role":"assistant","content":[{"type":"output_text","text":"done"}]}
        return [{"type":"response.created","response":{"id":rid}},{"type":"response.output_item.done","output_index":0,"item":it},
          {"type":"response.completed","response":{"id":rid,"usage":{"input_tokens":1,"input_tokens_details":None,"output_tokens":1,"output_tokens_details":None,"total_tokens":2}}}]
http.server.ThreadingHTTPServer(("127.0.0.1",PORT),H).serve_forever()
