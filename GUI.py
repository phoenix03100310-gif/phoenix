from tkinter import *
from scapy.all import *
from datetime import datetime
from threading import Thread

import tkinter.messagebox as tms
import argparse
import os


class gui:
    def add_firewall_rule(self, rule_name, ip):
        os.system(f'netsh advfirewall firewall add rule name={rule_name} dir=out action=block remoteip={ip}')
        os.system(f'netsh advfirewall firewall add rule name={rule_name} dir=in action=block remoteip={ip}')

    def __init__(self):
        # Tk 초기 셋팅값
        self.root = Tk()
        self.root.title("ip방화벽 프로그램")
        self.root.geometry("640x480")

        # 방화벽 GUI
        self.lb1 = Label(self.root, text="차단할 아이피 입력\n\n예) 192.168.x.x")
        self.lb1.pack()
        self.IP = Label(self.root, text='IP')
        self.IP.pack()
        self.en3 = Entry(self.root, width=15)
        self.en3.pack()
        self.port = Label(self.root, text='port')
        self.port.pack()

        self.en1 = Entry(self.root, width=15)
        self.en1.pack()
        self.b2 = Button(self.root, command=self.msgbox, text="확인")
        self.b2.pack()

        # 확장자 추출 GUI
        self.lb2 = Label(self.root, text="확장자 추출 현재 폴더 경로 입력\n\n예) C:\\User\\user1...")
        self.lb2.pack()
        self.en2 = Entry(self.root)
        self.en2.pack()

    def sniff_Filter(self):
        # Layer 3 소켓 강제 사용
        sniff(filter='tcp', prn=self.inbound_filter, count=100, store=False, opened_socket=conf.L3socket())
        sniff(filter='tcp', prn=self.outbound_filter, count=40, store=False, opened_socket=conf.L3socket())

    def Button_click(self):
        En3 = self.en3.get()  # IP
        En1 = self.en1.get()  # port

        os.system(f'netsh advfirewall firewall add rule name=TCP/{En1} protocol=TCP dir=in localport={En1} action=block remoteip={En3}')
        os.system(f'netsh advfirewall firewall add rule name=TCP/{En1} protocol=TCP dir=out localport={En1} action=block remoteip={En3}')

        thr1 = Thread(target=self.sniff_Filter)
        thr1.start()

    def msgbox(self):
        tms.showinfo("방화벽패킷차단규칙생성", message=self.en1.get() + " 패킷차단 규칙 생성 성공!")
        self.Button_click()

    def Button_click2(self):
        eg2 = self.en2.get()
        tms.showinfo('현재 폴더 경로', '지금 현재 폴더 경로는 ' + eg2 + '입니다')
        ext = ['.txt', '.jpg', '.png']
        for ext_len in range(0, len(ext)):
            for listdir in os.listdir():
                if ext[ext_len] in listdir:
                    tms.showinfo('확장자 이름 추출', listdir)

    def Btn(self):
        self.b1 = Button(self.root, command=self.Button_click2, text="확인")
        self.b1.pack()

    # 인바운드 패킷 필터링
    def inbound_filter(self, packet):
        now = str(datetime.now())[:19]
        if IP in packet and packet[IP].dst == self.en3.get():
            f_content = str(packet.summary())
            with open('inbound.txt', 'a') as file:
                file.write(now + '\t' + f_content + '\n')

    def outbound_filter(self, packet):
        now = str(datetime.now())[:19]
        if IP in packet and packet[IP].src == self.en3.get():
            f_content2 = str(packet.summary())
            with open('outbound.txt', 'a') as file:
                file.write(now + '\t' + f_content2 + '\n')


if __name__ == "__main__":
    GUI = gui()
    GUI.Btn()
    mainloop()
else:
    parser = argparse.ArgumentParser(description="옵션 추가")
    parser.add_argument("-one", "--one", dest="one", required=True)
    parser.add_argument("-two", "--two", dest="two", required=True)
    args = parser.parse_args()
