// Windows x64. Persistent per-user outbound blocks, ephemeral TCP loopback exception.
// No firewall defaults, existing providers or other applications are edited.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;

namespace IPHealth.Shield {
    internal sealed class AppRule {
        public string Path { get; set; }
        public string Id { get; set; }
    }

    // The owner file is stored under the protected installation directory.
    internal sealed class Registration {
        public string Instance { get; set; }
        public string Sid { get; set; }
        public string Profile { get; set; }
        public string ClientHash { get; set; }
        public string Binding { get; set; }
        public int Port { get; set; }
        public List<AppRule> Rules { get; set; }
    }

    internal sealed class Arena : IDisposable {
        readonly List<IntPtr> pointers = new List<IntPtr>();
        public IntPtr Reserve(int length) {
            var p=Marshal.AllocHGlobal(length);
            pointers.Add(p);
            return p;
        }
        public IntPtr Put(object value) {
            var p=Reserve(Marshal.SizeOf(value));
            Marshal.StructureToPtr(value,p,false);
            return p;
        }
        public N.Blob Blob(byte[] data) {
            var p=Reserve(data.Length);
            Marshal.Copy(data,0,p,data.Length);
            return new N.Blob{size=(uint)data.Length,data=p};
        }
        public void Dispose() {
            foreach(var p in pointers) Marshal.FreeHGlobal(p);
            pointers.Clear();
        }
    }

    internal sealed class Policy : IDisposable {
        // FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6 and the SDK condition identifiers.
        static readonly Guid[] Layers={
            new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
            new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")};
        static readonly Guid App=new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        static readonly Guid User=new Guid("af043a0a-b34d-4f86-979c-c90371af6e66");
        static readonly Guid Address=new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        static readonly Guid Protocol=new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        static readonly Guid Port=new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        const uint NoProvider=0x80320005, NoSublayer=0x80320007, NoFilter=0x80320003;
        readonly Registration reg;
        readonly string service;
        readonly Guid provider, sublayer;
        readonly byte[] tag, sd;
        IntPtr engine, permits;
        List<AppRule> current=new List<AppRule>();
        public bool Open { get { return permits!=IntPtr.Zero; } }
        public int Count { get { return current.Count; } }

        public Policy(Registration owner,string serviceName) {
            if(IntPtr.Size!=8 || Marshal.SizeOf(typeof(N.Filter))!=200 ||
               Marshal.SizeOf(typeof(N.Condition))!=40) throw new PlatformNotSupportedException();
            reg=owner; service=serviceName;
            if(reg.Port<1 || reg.Port>65535 || Guid.ParseExact(reg.Instance,"N")==Guid.Empty)
                throw new InvalidOperationException("registration");
            tag=Encoding.UTF8.GetBytes("IPHealthShield/1/"+service+"/"+reg.Instance);
            provider=Key("provider"); sublayer=Key("sublayer");
            // FWP_ACTRL_MATCH_FILTER (0x1), no other user or wildcard ACE.
            var acl=new RawSecurityDescriptor("O:SYG:SYD:(A;;0x1;;;"+reg.Sid+")");
            sd=new byte[acl.BinaryLength];
            acl.GetBinaryForm(sd,0);
            if(acl.DiscretionaryAcl.Count!=1) throw new InvalidOperationException("owner");
            engine=Start(false);
        }

        Guid Key(string name) {
            using(var sha=SHA256.Create())
                return new Guid(sha.ComputeHash(tag.Concat(Encoding.UTF8.GetBytes("|"+name)).ToArray()).Take(16).ToArray());
        }
        Guid RuleKey(AppRule r, int index) {
            return Key(index.ToString(System.Globalization.CultureInfo.InvariantCulture)+"|"+r.Id);
        }
        static void Check(uint rc) {
            if(rc!=0) throw new InvalidOperationException("WFP-"+rc.ToString("X8"));
        }
        static void Require(bool ok) {
            if(!ok) throw new InvalidOperationException("WFP-ownership-or-fields");
        }
        static T Read<T>(IntPtr pointer) where T:struct {
            Require(pointer!=IntPtr.Zero);
            return (T)Marshal.PtrToStructure(pointer,typeof(T));
        }
        static byte[] Data(N.Blob b) {
            Require(b.size>0 && b.size<=65536 && b.data!=IntPtr.Zero);
            byte[] result=new byte[b.size];
            Marshal.Copy(b.data,result,0,result.Length);
            return result;
        }
        static IntPtr Start(bool temporary) {
            N.Session s=new N.Session{key=Guid.NewGuid(),flags=temporary?1u:0u,timeout=1500};
            s.display.name="IP Health – Claude protection";
            IntPtr h;
            Check(N.FwpmEngineOpen0(null,10,IntPtr.Zero,ref s,out h));
            return h;
        }
        static void Transaction(IntPtr h,Action work) {
            Check(N.FwpmTransactionBegin0(h,0));
            try { work(); Check(N.FwpmTransactionCommit0(h)); }
            catch { N.FwpmTransactionAbort0(h); throw; }
        }
        static string AppId(string file) {
            IntPtr p;
            Check(N.FwpmGetAppIdFromFileName0(file,out p));
            try { return Convert.ToBase64String(Data(Read<N.Blob>(p))); }
            finally { N.FwpmFreeMemory0(ref p); }
        }
        public bool HasProvider() {
            Guid key=provider; IntPtr p;
            uint rc=N.FwpmProviderGetByKey0(engine,ref key,out p);
            if(rc==NoProvider) return false;
            Check(rc);
            try {
                var v=Read<N.Provider>(p);
                Require(v.key==provider && v.flags==1 && v.service==service && Data(v.data).SequenceEqual(tag));
                return true;
            } finally { N.FwpmFreeMemory0(ref p); }
        }
        public bool HasSublayer() {
            Guid key=sublayer; IntPtr p;
            uint rc=N.FwpmSubLayerGetByKey0(engine,ref key,out p);
            if(rc==NoSublayer) return false;
            Check(rc);
            try {
                var v=Read<N.Sublayer>(p);
                Require(v.key==sublayer && (v.flags&1)==1 && Read<Guid>(v.provider)==provider &&
                        Data(v.data).SequenceEqual(tag));
                return true;
            } finally { N.FwpmFreeMemory0(ref p); }
        }
        void Infrastructure() {
            using(var a=new Arena()) {
                if(!HasProvider()) {
                    var p=new N.Provider{key=provider,flags=1,data=a.Blob(tag),service=service};
                    p.display.name=service;
                    Check(N.FwpmProviderAdd0(engine,ref p,IntPtr.Zero));
                }
                if(!HasSublayer()) {
                    var s=new N.Sublayer{key=sublayer,flags=1,provider=a.Put(provider),data=a.Blob(tag),weight=53720};
                    s.display.name=service;
                    Check(N.FwpmSubLayerAdd0(engine,ref s,IntPtr.Zero));
                }
                Require(HasProvider() && HasSublayer());
            }
        }

        // 0 and 1 block IPv4/6. 2 is the only permit: TCP 127.0.0.1:<selected port>.
        static N.Condition Scalar(Guid key,uint type,uint number) {
            return new N.Condition{key=key,value=new N.Value{type=type,number=number}};
        }
        N.Condition[] Conditions(Arena a,AppRule r,bool allow) {
            var list=new List<N.Condition>{
                new N.Condition{key=App,value=new N.Value{type=12,pointer=a.Put(a.Blob(Convert.FromBase64String(r.Id)))}},
                new N.Condition{key=User,value=new N.Value{type=14,pointer=a.Put(a.Blob(sd))}}
            };
            if(allow) {
                list.Add(Scalar(Address,3,0x7f000001));
                list.Add(Scalar(Protocol,1,6));
                list.Add(Scalar(Port,2,(uint)reg.Port));
            }
            return list.ToArray();
        }
        void Add(AppRule r,int index) {
            bool allow=index==2;
            using(var a=new Arena()) {
                var list=Conditions(a,r,allow);
                IntPtr arr=a.Reserve(list.Length*40);
                for(int i=0;i<list.Length;i++)
                    Marshal.StructureToPtr(list[i],IntPtr.Add(arr,i*40),false);
                N.Filter val=new N.Filter {
                    key=RuleKey(r,index),flags=allow?0u:1u,provider=a.Put(provider),
                    data=a.Blob(tag),layer=Layers[index%2],sublayer=sublayer,
                    weight=new N.Value{type=4,pointer=a.Put(allow?2L:1L)},
                    count=(uint)list.Length,conditions=arr,
                    action=new N.Action{type=allow?4098u:4097u}
                };
                val.display.name=service+(allow?" / proxy":" / block");
                ulong id;
                Check(N.FwpmFilterAdd0(allow?permits:engine,ref val,IntPtr.Zero,out id));
            }
        }
        bool Exists(AppRule r,int index) {
            bool allow=index==2;
            Guid key=RuleKey(r,index); IntPtr p;
            uint rc=N.FwpmFilterGetByKey0(engine,ref key,out p);
            if(rc==NoFilter) return false;
            Check(rc);
            try {
                var f=Read<N.Filter>(p);
                Require(f.key==key && f.sublayer==sublayer && Read<Guid>(f.provider)==provider &&
                    f.layer==Layers[index%2] && Data(f.data).SequenceEqual(tag) &&
                    (f.flags&~0x40u)==(allow?0u:1u) && f.action.type==(allow?4098u:4097u) &&
                    f.weight.type==4 && Read<long>(f.weight.pointer)==(allow?2:1));
                using(var a=new Arena()) {
                    var want=Conditions(a,r,allow).ToDictionary(c=>c.key);
                    Require(f.count==want.Count);
                    for(int i=0;i<f.count;i++) {
                        var c=Read<N.Condition>(IntPtr.Add(f.conditions,40*i));
                        var w=want[c.key]; want.Remove(c.key);
                        Require(c.match==0 && w.value.type==c.value.type);
                        if(c.key==User || c.key==App)
                            Require(Data(Read<N.Blob>(c.value.pointer)).SequenceEqual(Data(Read<N.Blob>(w.value.pointer))));
                        else {
                            ulong mask=c.value.type==1?255UL:c.value.type==2?65535UL:4294967295UL;
                            Require((c.value.number&mask)==w.value.number);
                        }
                    }
                    Require(want.Count==0);
                }
                return true;
            } finally { N.FwpmFreeMemory0(ref p); }
        }
        public void Reconcile(IEnumerable<string> approved,Action writeJournal) {
            Close();
            var next=new List<AppRule>();
            foreach(string path in approved.Distinct(StringComparer.OrdinalIgnoreCase)) {
                string id=AppId(path);
                var item=reg.Rules.FirstOrDefault(x=>x.Id==id);
                if(item==null) {
                    Require(reg.Rules.Count<512);
                    item=new AppRule{Path=path,Id=id};
                    reg.Rules.Add(item);
                }
                if(!next.Contains(item)) next.Add(item);
            }
            // Journal before the transaction, including retired executables for removal.
            writeJournal();
            Transaction(engine,delegate {
                Infrastructure();
                foreach(var r in reg.Rules)
                    for(int i=0;i<2;i++) if(!Exists(r,i)) {
                        Add(r,i);
                        // BFE readback must match before any persistent change can commit.
                        Require(Exists(r,i));
                    }
            });
            current=next;
            Verify();
        }
        public void Verify() {
            Require(HasProvider() && HasSublayer());
            foreach(var r in reg.Rules) {
                Require(Exists(r,0) && Exists(r,1));
                Require(Exists(r,2)==(Open && current.Contains(r)));
            }
        }
        public void Grant() {
            if(Open) return;
            Require(current.Count>0);
            Verify();
            permits=Start(true);
            try {
                Transaction(permits,delegate { foreach(var r in current) Add(r,2); });
                Verify();
            } catch { Close(); throw; }
        }
        public void Close() {
            if(!Open) return;
            Check(N.FwpmEngineClose0(permits));
            permits=IntPtr.Zero;
            Require(!reg.Rules.Any(r=>Exists(r,2)));
        }
        public void Remove() {
            Close();
            Transaction(engine,delegate {
                foreach(var r in reg.Rules) {
                    Require(!Exists(r,2));
                    for(int i=0;i<2;i++) if(Exists(r,i)) {
                        var k=RuleKey(r,i);
                        Check(N.FwpmFilterDeleteByKey0(engine,ref k));
                    }
                }
                Guid s=sublayer,p=provider;
                if(HasSublayer()) Check(N.FwpmSubLayerDeleteByKey0(engine,ref s));
                if(HasProvider()) Check(N.FwpmProviderDeleteByKey0(engine,ref p));
            });
            Require(!HasProvider() && !HasSublayer());
            foreach(var r in reg.Rules) Require(!Exists(r,0) && !Exists(r,1) && !Exists(r,2));
        }
        public void Dispose() {
            if(permits!=IntPtr.Zero) N.FwpmEngineClose0(permits);
            if(engine!=IntPtr.Zero) N.FwpmEngineClose0(engine);
            permits=engine=IntPtr.Zero;
        }
    }
}
