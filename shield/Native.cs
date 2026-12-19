// Win32 WFP ABI copied from the reviewed real-Windows scoped experiment.
using System;
using System.Runtime.InteropServices;
public static class N {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct Display { [MarshalAs(UnmanagedType.LPWStr)] public string name; [MarshalAs(UnmanagedType.LPWStr)] public string description; }
    [StructLayout(LayoutKind.Sequential)] public struct Blob { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct Session { public Guid key; public Display display; public uint flags, timeout, pid; public IntPtr sid; [MarshalAs(UnmanagedType.LPWStr)] public string user; public int kernel; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct Provider { public Guid key; public Display display; public uint flags; public Blob data; [MarshalAs(UnmanagedType.LPWStr)] public string service; }
    [StructLayout(LayoutKind.Sequential)]
    public struct Sublayer { public Guid key; public Display display; public uint flags; public IntPtr provider; public Blob data; public ushort weight; }
    [StructLayout(LayoutKind.Explicit, Size=16)]
    public struct Value { [FieldOffset(0)] public uint type; [FieldOffset(8)] public ulong number; [FieldOffset(8)] public IntPtr pointer; }
    [StructLayout(LayoutKind.Sequential)] public struct Condition { public Guid key; public uint match; public Value value; }
    [StructLayout(LayoutKind.Sequential)] public struct Action { public uint type; public Guid key; }
    [StructLayout(LayoutKind.Explicit, Size=16)] public struct Context { [FieldOffset(0)] public ulong raw; [FieldOffset(0)] public Guid key; }
    [StructLayout(LayoutKind.Sequential)]
    public struct Filter { public Guid key; public Display display; public uint flags; public IntPtr provider; public Blob data; public Guid layer, sublayer; public Value weight; public uint count; public IntPtr conditions; public Action action; public Context context; public IntPtr reserved; public ulong id; public Value effectiveWeight; }

    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] public static extern uint FwpmEngineOpen0(string server, uint authentication, IntPtr identity, ref Session session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderAdd0(IntPtr engine, ref Provider value, IntPtr security);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer value, IntPtr security);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter value, IntPtr security, out ulong id);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr value);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderGetByKey0(IntPtr engine, ref Guid key, out IntPtr value);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr value);
    [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode)] public static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
    [DllImport("fwpuclnt.dll")] public static extern void FwpmFreeMemory0(ref IntPtr pointer);

    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr h, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr h, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionBegin0(IntPtr h, uint flags);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionCommit0(IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionAbort0(IntPtr h);
}