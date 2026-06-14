import ctypes, ctypes.util, struct, subprocess, sys, os

Libc = ctypes.CDLL(ctypes.util.find_library("c"))
ChunkSize = 0x10000

class MemScanner:
    def __init__(self, ProcessName):
        if os.geteuid() != 0:
            print("need root")
            sys.exit(1)
        try:
            Out = subprocess.check_output(["pgrep", "-x", ProcessName], stderr=subprocess.DEVNULL)
            self.Pid = int(Out.decode().strip().split("\n")[0])
        except:
            print(f"can't find {ProcessName}")
            sys.exit(1)
        TaskPort = ctypes.c_uint32(0)
        if Libc.task_for_pid(Libc.mach_task_self(), self.Pid, ctypes.byref(TaskPort)):
            print("task_for_pid failed")
            sys.exit(1)
        self.Task = TaskPort.value
        self.Regions = self.GetRegions()
        print(f"pid {self.Pid}, {len(self.Regions)} regions")

    def GetRegions(self):
        Result = []
        Addr = ctypes.c_uint64(0)
        Size = ctypes.c_uint64(0)
        Info = (ctypes.c_int * 10)()
        Cnt = ctypes.c_uint32(10)
        while True:
            if Libc.mach_vm_region(self.Task, ctypes.byref(Addr), ctypes.byref(Size), 13, ctypes.cast(Info, ctypes.c_void_p), ctypes.byref(Cnt), ctypes.byref(ctypes.c_uint32(0))):
                break
            Result.append((Addr.value, Size.value))
            Addr = ctypes.c_uint64(Addr.value + Size.value)
        return Result

    def ReadMem(self, Addr, Size):
        Buf = (ctypes.c_char * Size)()
        OutSize = ctypes.c_uint64(Size)
        if Libc.mach_vm_read_overwrite(self.Task, ctypes.c_uint64(Addr), ctypes.c_uint64(Size), ctypes.byref(Buf), ctypes.byref(OutSize)):
            return None
        return bytes(Buf[:OutSize.value])

    def ResolveRip(self, Data, Off, Base):
        if Off + 3 < len(Data) and Data[Off] == 0x48 and Data[Off + 1] in (0x8D, 0x8B) and (Data[Off + 2] & 0xC7) == 0x05:
            return Base + Off + 7 + struct.unpack_from("<i", Data, Off + 3)[0]
        return None

    def ScanSig(self, SigStr):
        Pat, Mask = [], []
        for T in SigStr.strip().split():
            if T in ("?", "??"):
                Pat.append(0)
                Mask.append(False)
            else:
                Pat.append(int(T, 16))
                Mask.append(True)

        for Rb, Rs in self.Regions:
            Off = 0
            while Off < Rs:
                N = min(ChunkSize + len(Pat) - 1, Rs - Off)
                Buf = self.ReadMem(Rb + Off, N)
                if Buf:
                    for I in range(len(Buf) - len(Pat) + 1):
                        for J in range(len(Pat)):
                            if Mask[J] and Buf[I + J] != Pat[J]:
                                break
                        else:
                            HitAddr = Rb + Off + I
                            RipAddr = self.ResolveRip(Buf, I, Rb + Off)
                            return HitAddr, RipAddr
                Off += ChunkSize
        return None, None

if __name__ == "__main__":
    Scanner = MemScanner("RobloxPlayer")

    SigList = [
        ("TaskScheduler", "48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 89 44 24 ?? 48 8D 0D"),
        ("GetGlobalState", "48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 8B 78 ?? E8 ?? ?? ?? ?? 48 8B F8"),
        ("Luau_Load", "55 48 89 E5 41 57 41 56 41 55 41 54 53 48 81 EC ?? ?? ?? ?? 48 89 BD"),
    ]

    for SigName, SigStr in SigList:
        Addr, RipAddr = Scanner.ScanSig(SigStr)
        if Addr:
            if RipAddr:
                print(f"  {SigName} at {hex(Addr)} -> {hex(RipAddr)}")
            else:
                print(f"  {SigName} at {hex(Addr)}")
        else:
            print(f"  {SigName} not found")
