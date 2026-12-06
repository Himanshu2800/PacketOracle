import argparse
import uvicorn

def main(argv=None):
    p=argparse.ArgumentParser(description='Local PacketOracle security console')
    p.add_argument('--port',type=int,default=8765)
    args=p.parse_args(argv)
    uvicorn.run('console.app:app',host='127.0.0.1',port=args.port,access_log=False)

if __name__=='__main__':
    main()
