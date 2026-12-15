//     public class ProcessTraceData : ITraceData  
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public int ParentProcessId { get; set; }
//         public string ParentImageName { get; set; }
//         public string ProcessName { get; set; }
//         public string CommandLine { get; set; }
//         public string ImageFileName { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public bool IsStart { get; set; }
//         public int ExitCode { get; set; }
//         // Hex MD5 of the process image; empty if unreadable or the PID is unknown.
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class ThreadTraceData : ITraceData 
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; } 
//         public int ParentProcessId { get; set; }
//         public int ThreadId { get; set; }
//         public string ProcessName { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public bool IsStart { get; set; }

//         public ulong Win32StartAddr { get; set; }
//         public string ProcessImagePath { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class ImageLoadTraceData: ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public string FileName { get; set; }
//         public ulong ImageBase { get; set; }
//         public int ImageSize { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public bool IsLoad { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public string ImagePath { get; set; }
//         // Of the process image, not the loaded ImagePath.
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class FileIOTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public int ThreadId { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public string FileName { get; set; }
//         public string NewFileName { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public string OperationType { get; set; }
//         public ulong FileObject { get; set; }
//         public long Size { get; set; }
//         public long Offset { get; set; }
//         public int CreateOptions { get; set; }
//         public string DesiredAccesses { get; set; }
//         public string SecurityInformation { get; set; }
//         public string OriginCallback { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class RegistryTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public int ThreadId { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public string KeyName { get; set; }
//         public ulong KeyHandle { get; set; }
//         public string ValueName { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public string OperationType { get; set; }
//         public int Status { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class NetworkIOTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public int Size { get; set; }
//         public DateTime TimeStamp { get; set; }

//         public bool IsSend { get; set; }
//         public string LocalAddress { get; set; }
//         public string RemoteAddress { get; set; }
//         public int LocalPort { get; set; }
//         public int RemotePort { get; set; }
//         public bool IsIPv6 { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class NetworkPacketTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public byte[] PacketData { get; set; }
//         public int PacketLength { get; set; }
//         public bool IsInbound { get; set; }
//         public string Protocol { get; set; }
//         public string LocalAddress { get; set; }
//         public string RemoteAddress { get; set; }
//         public int LocalPort { get; set; }
//         public int RemotePort { get; set; }
//         public bool IsIPv6 { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class ApiCallTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public int SourceThreadId { get; set; }
//         public string SourceProcessName { get; set; }
//         public string SourceImagePath { get; set; }
//         public int TargetProcessId { get; set; }
//         public string TargetProcessName { get; set; }
//         public string TargetImagePath { get; set; }
//         public int TargetParentProcessId { get; set; }
//         public uint DesiredAccess { get; set; }
//         public string DesiredAccessString { get; set; }
//         public int ReturnStatus { get; set; }
//         public bool IsSuccess { get; set; }
//         public bool IsEntry { get; set; }
//         public int OperationType { get; set; }
//         public DateTime TimeStamp { get; set; }
//         // Of the source process, like CertInfo.
//         public string Md5 { get; set; }
//         public string TargetMd5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class TaskSchedulerTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public int ThreadId { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public string TaskName { get; set; }
//         public string UserName { get; set; }
//         public string EventName { get; set; }
//         public string ActionName { get; set; }
//         public int ResultCode { get; set; }
//         public int EventId { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }

//     }

//     public class CpuSampleTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public int ThreadId { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public ulong InstructionPointer { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public uint Count { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class DefenderTraceData : ITraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public int EventId { get; set; }
//         public string EventName { get; set; }
//         public string ThreatName { get; set; }
//         public string Severity { get; set; }
//         public string Category { get; set; }
//         public string Path { get; set; }
//         public string ActionTaken { get; set; }
//         public string DetectionSource { get; set; }
//         public string DetectionOrigin { get; set; }
//         public string DetectionType { get; set; }
//         public string DetectionUser { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public string FormattedMessage { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public Dictionary<string, string> Details { get; set; } = new Dictionary<string, string>();
//         // Of the process image, not the threat Path.
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public class EventLogTraceData
//     {
//         public string id { get; set; }
//         public int EventId { get; set; }
//         public long RecordId { get; set; }
//         public string Channel { get; set; }
//         public string Provider { get; set; }
//         public int ProcessId { get; set; }
//         public int ThreadId { get; set; }
//         public byte Level { get; set; }
//         public string LevelName { get; set; }
//         public string Task { get; set; }
//         public string Opcode { get; set; }
//         public string Keywords { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public string MachineName { get; set; }
//         public string UserSid { get; set; }
//         public Dictionary<string, string> Data { get; set; } = new Dictionary<string, string>();
//         public CertificateInfo CertInfo { get; set; }
//     }

//     public enum LogDropReason
//     {
//         Overwritten = 0,   // writer lapped the reader
//         CorruptRecord = 1, // bad record size; skipped ahead
//         TornRecord = 2,    // overwritten while being copied
//         ReadError = 3,     // reader failed; see Error
//         RingReset = 4,     // tracer restarted
//         SubscriberQueueFull = 5 // a subscriber running on its own threads fell behind; see Error for its name

//     }

//     // DroppedBytes is approximate; records are variable-size.
//     public class DroppedLogsTraceData
//     {
//         public string RingName { get; set; }
//         public LogDropReason Reason { get; set; }
//         public ulong DroppedBytes { get; set; }
//         public string Error { get; set; }
//         public DateTime TimeStamp { get; set; }
//     }

//     public class VirtualMemoryTraceData
//     {
//         public string id { get; set; }
//         public int ProcessId { get; set; }
//         public string ProcessName { get; set; }
//         public string ProcessImagePath { get; set; }
//         public ulong BaseAddress { get; set; }
//         public long RegionSize { get; set; }
//         public DateTime TimeStamp { get; set; }
//         public string OperationType { get; set; }
//         public int Flags { get; set; }
//         public string Md5 { get; set; }
//         public CertificateInfo CertInfo { get; set; }
//     }