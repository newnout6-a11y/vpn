"""Isolated LAN-in-one-process test. All bind/dial targets hardcoded 127.0.0.1.
SOCKS peer only relays a single authorized loopback HTTP origin. No arbitrary targets.
Invoked with exact harness executable, no config, no changes to external network.
"""
import contextlib, http.server, json, os, socket, socketserver, subprocess, sys, threading, time, struct, pathlib
HERE=pathlib.Path(__file__).resolve().parent
record=[];lock=threading.Lock()
def observed(event):
 with lock:record.append(event)
class Origin(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  if self.path not in ('/direct','/redirect','/reqwest','/raw','/after-fault'):
   observed('UNEXPECTED origin '+self.path);self.send_error(404);return
  observed('origin '+self.path)
  if self.path=='/redirect':self.send_response(302);self.send_header('Location','/must-not-follow');self.end_headers();return
  body=('dot-loop-'+self.path).encode();self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*a):pass
class Server(socketserver.ThreadingTCPServer):
 daemon_threads=True;allow_reuse_address=True
 def handle_error(self,*a): observed('UNEXPECTED fixture exception')
def readn(sock,n):
 b=b''
 while len(b)<n:
  x=sock.recv(n-len(b))
  if not x: raise EOFError
  b+=x
 return b
def peer(mode,end):
 class Handler(socketserver.BaseRequestHandler):
  def handle(self):
   s=self.request;s.settimeout(2)
   try:
    if mode=='stall':observed('stall accepted');time.sleep(.40);return
    ver,n=readn(s,2);methods=readn(s,n);assert ver==5
    auth=mode=='auth';want=2 if auth else 0
    if want not in methods: s.sendall(bytes([5,255]));observed('no acceptable authentication');return
    s.sendall(bytes([5,want]))
    if auth:
     v,n=readn(s,2);u=readn(s,n);pw=readn(s,readn(s,1)[0]);good=(v,u,pw)==(1,b'fixture',b'x%41:y')
     s.sendall(bytes([1,0 if good else 1]));observed('authentication '+('accepted' if good else 'rejected'))
     if not good:return
    ver,cmd,res,at=readn(s,4); assert (ver,cmd,res)==(5,1,0)
    if at==1: h=socket.inet_ntoa(readn(s,4))
    elif at==3: h=readn(s,readn(s,1)[0]).decode('ascii')
    else:raise AssertionError('unexpected non-loopback address family')
    port=int.from_bytes(readn(s,2),'big')
    assert (h,port)==end,'fixture accepts only its own ephemeral origin'
    if mode=='refuse':s.sendall(bytes([5,5,0,1,0,0,0,0,0,0]));observed('upstream refused');return
    with socket.create_connection(end,timeout=2) as origin:
     s.sendall(bytes([5,0,0,1,127,0,0,1,0,0]));data=b''
     while b'\r\n\r\n' not in data and len(data)<4096:data+=readn(s,1)
     observed('relay '+data.split(b' ')[1].decode('ascii'))
     origin.sendall(data)
     while True:
      data=origin.recv(65536)
      if not data:break
      s.sendall(data)
   except (EOFError,BrokenPipeError,ConnectionResetError):pass
 return Handler
def start(server):
 threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.025},daemon=True).start()
 return server
def main():
 with contextlib.ExitStack() as st:
  def owned(s):
   start(s);st.callback(s.server_close);st.callback(s.shutdown);return s
  origin=owned(Server(('127.0.0.1',0),Origin));ep=origin.server_address
  peers=[owned(Server(('127.0.0.1',0),peer(mode,ep))) for mode in ['auth','refuse','stall']]
  # Bound socket stays reserved without listen so connect is reliably refused.
  dead=st.enter_context(socket.socket());dead.bind(('127.0.0.1',0));port=dead.getsockname()[1]
  env={k:v for k,v in os.environ.items() if 'proxy' not in k.lower()}
  env.update(HTTP_PROXY=f'http://127.0.0.1:{port}',HTTPS_PROXY=f'http://127.0.0.1:{port}',ALL_PROXY=f'http://127.0.0.1:{port}',NO_PROXY='')
  run=subprocess.run([sys.argv[1],str(ep[1]),*[str(s.server_address[1]) for s in peers],str(port)],capture_output=True,timeout=12,env=env,text=True)
  print(run.stdout,end='');print(run.stderr,end='');print('PEER OBSERVATIONS:',json.dumps(record));run.check_returncode()
  expected={'origin '+p for p in ('/direct','/redirect','/reqwest','/raw','/after-fault')}
  assert set(r for r in record if r.startswith('origin '))==expected
  assert sum(r.startswith('origin ') for r in record)==5
  assert sorted(r for r in record if r.startswith('relay '))==sorted('relay '+p for p in ('/reqwest','/raw','/after-fault'))
  assert not any('UNEXPECTED' in s for s in record)
  assert record.count('authentication accepted')==3 and record.count('authentication rejected')==1 and record.count('no acceptable authentication')==1 and record.count('upstream refused')==1
  print('PASS independent server-side traffic witnesses; no fallbacks, external sockets, TUN, or WFP in this fixture')
if __name__=='__main__':main()
