using System.Runtime.InteropServices;

namespace Beskar.Secrets.Vault;

internal static unsafe class FileHardening
{
   private const uint TokenQuery = 0x0008;
   private const int TokenUserInfoClass = 1;
   private const uint SddlRevision1 = 1;
   private const int SeFileObject = 1;
   private const uint DaclSecurityInformation = 0x00000004;
   private const uint ProtectedDaclSecurityInformation = 0x80000000;

   private static readonly Lock SidGate = new();
   private static bool _sidResolved;
   private static string? _currentUserSid;

   internal static void ApplyOwnerOnlyPermissions(string path)
   {
      if (string.IsNullOrWhiteSpace(path))
      {
         return;
      }

      if (OperatingSystem.IsWindows())
      {
         TryApplyWindowsOwnerOnlyDacl(path);
         return;
      }

      try
      {
         File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
      }
      catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
      {
      }
   }

   internal static void TryFlushParentDirectory(string filePath)
   {
      if (OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(filePath))
      {
         return;
      }

      var directory = Path.GetDirectoryName(Path.GetFullPath(filePath));

      if (string.IsNullOrEmpty(directory))
      {
         return;
      }

      try
      {
         var fd = PosixOpen(directory, 0);

         if (fd < 0)
         {
            return;
         }

         try
         {
            _ = PosixFsync(fd);
         }
         finally
         {
            _ = PosixClose(fd);
         }
      }
      catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
      {
      }
   }

   private static void TryApplyWindowsOwnerOnlyDacl(string path)
   {
      var userSid = GetCurrentWindowsUserSid();

      if (string.IsNullOrEmpty(userSid))
      {
         return;
      }

      var sddl = $"D:P(A;;FA;;;{userSid})";
      nint securityDescriptor = 0;

      try
      {
         if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SddlRevision1,
            out securityDescriptor,
            out _))
         {
            return;
         }

         if (!GetSecurityDescriptorDacl(
            securityDescriptor,
            out var daclPresent,
            out var pDacl,
            out _) || !daclPresent)
         {
            return;
         }

         _ = SetNamedSecurityInfoW(
            path,
            SeFileObject,
            DaclSecurityInformation | ProtectedDaclSecurityInformation,
            psidOwner: 0,
            psidGroup: 0,
            pDacl: pDacl,
            pSacl: 0);
      }
      finally
      {
         if (securityDescriptor != 0)
         {
            _ = LocalFree(securityDescriptor);
         }
      }
   }

   private static string? GetCurrentWindowsUserSid()
   {
      if (_sidResolved)
      {
         return _currentUserSid;
      }

      lock (SidGate)
      {
         if (_sidResolved)
         {
            return _currentUserSid;
         }

         _currentUserSid = QueryCurrentWindowsUserSid();
         _sidResolved = true;
         return _currentUserSid;
      }
   }

   private static string? QueryCurrentWindowsUserSid()
   {
      nint tokenHandle = 0;
      nint sidStringPtr = 0;

      try
      {
         if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out tokenHandle))
         {
            return null;
         }

         _ = GetTokenInformation(tokenHandle, TokenUserInfoClass, null, 0, out var requiredLength);

         if (requiredLength == 0 || requiredLength > 4096)
         {
            return null;
         }

         var buffer = NativeMemory.AllocZeroed(requiredLength);

         try
         {
            if (!GetTokenInformation(tokenHandle, TokenUserInfoClass, buffer, requiredLength, out _))
            {
               return null;
            }

            var sidPtr = *(nint*)buffer;

            if (sidPtr == 0 || !ConvertSidToStringSidW(sidPtr, out sidStringPtr) || sidStringPtr == 0)
            {
               return null;
            }

            return Marshal.PtrToStringUni(sidStringPtr);
         }
         finally
         {
            NativeMemory.Free(buffer);
         }
      }
      finally
      {
         if (sidStringPtr != 0)
         {
            _ = LocalFree(sidStringPtr);
         }

         if (tokenHandle != 0)
         {
            _ = CloseHandle(tokenHandle);
         }
      }
   }

   [DllImport("kernel32.dll")]
   private static extern nint GetCurrentProcess();

   [DllImport("kernel32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool CloseHandle(nint hObject);

   [DllImport("kernel32.dll", SetLastError = true)]
   private static extern nint LocalFree(nint hMem);

   [DllImport("advapi32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

   [DllImport("advapi32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool GetTokenInformation(
      nint tokenHandle,
      int tokenInformationClass,
      void* tokenInformation,
      uint tokenInformationLength,
      out uint returnLength);

   [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool ConvertSidToStringSidW(nint pSid, out nint stringSid);

   [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
      string stringSecurityDescriptor,
      uint stringSdRevision,
      out nint securityDescriptor,
      out uint securityDescriptorSize);

   [DllImport("advapi32.dll", SetLastError = true)]
   [return: MarshalAs(UnmanagedType.Bool)]
   private static extern bool GetSecurityDescriptorDacl(
      nint pSecurityDescriptor,
      [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclPresent,
      out nint pDacl,
      [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclDefaulted);

   [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
   private static extern uint SetNamedSecurityInfoW(
      string pObjectName,
      int objectType,
      uint securityInfo,
      nint psidOwner,
      nint psidGroup,
      nint pDacl,
      nint pSacl);

   [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi, SetLastError = true)]
   private static extern int PosixOpen(string pathname, int flags);

   [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
   private static extern int PosixFsync(int fd);

   [DllImport("libc", EntryPoint = "close", SetLastError = true)]
   private static extern int PosixClose(int fd);
}
