#include <stdio.h>
#include <windows.h>
#include "pch.h"
#include <tchar.h>  
#include <strsafe.h>

#define BUFFER_FILE ".\\CodesByFound.txt" 


typedef BOOL(WINAPI* WriteProcessMemory_)(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesWritten);

char OrgWriteProcMem[50] = {};  


BOOL RestoreHook(LPVOID lpAddr, CHAR* OrgBytes);
BOOL PlaceHook(LPVOID lpAddr, PVOID lpHookAddr, CHAR* lpSaveBytes);


BOOL hWriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesWritten)
{
    HANDLE hFile;
    DWORD BytesWritten;
    CHAR lpMessage[5000];
    unsigned char originalBytes[50];

  
    if (!ReadProcessMemory(hProcess, lpBaseAddress, originalBytes, nSize, NULL)) {
        MessageBox(NULL, "ReadProcessMemory failed", NULL, 0);
        return FALSE;
    }


    hFile = CreateFile((LPCSTR)BUFFER_FILE, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        MessageBox(NULL, "CreateFile: Failed to write buffer to file", NULL, 0);
        return FALSE;
    }

  
    SetFilePointer(hFile, 0, NULL, FILE_END);

 
    WriteFile(hFile, "[~] Scan Bytes (Hex): ", 21, &BytesWritten, NULL);
    for (SIZE_T i = 0; i < nSize; ++i)
    {
        char buffer[10];
        sprintf_s(buffer, sizeof(buffer), "0x%02X", originalBytes[i]);
        WriteFile(hFile, buffer, strlen(buffer), &BytesWritten, NULL);

    
        if (i < nSize - 1) {
            WriteFile(hFile, ", ", 2, &BytesWritten, NULL);
        }
    }

    WriteFile(hFile, "\n", 1, &BytesWritten, NULL);  


    WriteFile(hFile, "[~] Scan Bytes (Array): ", 23, &BytesWritten, NULL);
    for (SIZE_T i = 0; i < nSize; ++i)
    {
        char buffer[10];
        sprintf_s(buffer, sizeof(buffer), "%02X", originalBytes[i]);
        WriteFile(hFile, buffer, strlen(buffer), &BytesWritten, NULL);

       
        if (i < nSize - 1) {
            WriteFile(hFile, " ", 1, &BytesWritten, NULL);
        }
    }

    WriteFile(hFile, "\n", 1, &BytesWritten, NULL);  

  
    WriteFile(hFile, "[~] Replace Bytes (Hex): ", 24, &BytesWritten, NULL);
    unsigned char* modifiedBuffer = (unsigned char*)lpBuffer; 
    for (SIZE_T i = 0; i < nSize; ++i)
    {
        char buffer[10];
        sprintf_s(buffer, sizeof(buffer), "0x%02X", modifiedBuffer[i]);
        WriteFile(hFile, buffer, strlen(buffer), &BytesWritten, NULL);

        if (i < nSize - 1) {
            WriteFile(hFile, ", ", 2, &BytesWritten, NULL);
        }
    }

    WriteFile(hFile, "\n", 1, &BytesWritten, NULL); 


    WriteFile(hFile, "[~] Replace Bytes (Array): ", 26, &BytesWritten, NULL);
    for (SIZE_T i = 0; i < nSize; ++i)
    {
        char buffer[10];
        sprintf_s(buffer, sizeof(buffer), "%02X", modifiedBuffer[i]);
        WriteFile(hFile, buffer, strlen(buffer), &BytesWritten, NULL);

        if (i < nSize - 1) {
            WriteFile(hFile, " ", 1, &BytesWritten, NULL);
        }
    }

    WriteFile(hFile, "\n", 1, &BytesWritten, NULL); 

  
    StringCchPrintf(lpMessage, sizeof(lpMessage), "Detected WriteProcessMemory.\n\nStored buffer in %s (%d bytes)\n", BUFFER_FILE, nSize);
    MessageBox(NULL, (LPCTSTR)lpMessage, "WriteProcessMemory Intercepted", 0);

    CloseHandle(hFile);  

    LPVOID lpAddr = (LPVOID)GetProcAddress(GetModuleHandle("kernel32"), "WriteProcessMemory");
    RestoreHook(lpAddr, OrgWriteProcMem); 

    WriteProcessMemory_ cWriteProcessMemory = (WriteProcessMemory_)GetProcAddress(GetModuleHandle("kernel32"), "WriteProcessMemory");
    BOOL bRet = cWriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten);

   
    PlaceHook(lpAddr, &hWriteProcessMemory, OrgWriteProcMem);
    return bRet;
}


BOOL RestoreHook(LPVOID lpAddr, CHAR* OrgBytes)
{
    DWORD oldProtect, oldOldProtect;

    VirtualProtect(lpAddr, 50, PAGE_EXECUTE_READWRITE, &oldProtect);
    memcpy(lpAddr, OrgBytes, 50);
    VirtualProtect(lpAddr, 50, oldProtect, &oldProtect);

    return TRUE;
}


BOOL PlaceHook(LPVOID lpAddr, PVOID lpHookAddr, CHAR* lpSaveBytes)
{
    DWORD oldProtect, oldOldProtect;

    memcpy(lpSaveBytes, lpAddr, 50);  

    unsigned char boing[] = { 0x49, 0xbb, 0xde, 0xad, 0xc0, 0xde, 0xde, 0xad, 0xc0, 0xde, 0x41, 0xff, 0xe3 };
    *(void**)(boing + 2) = lpHookAddr; 

    VirtualProtect(lpAddr, 13, PAGE_EXECUTE_READWRITE, &oldProtect);
    memcpy(lpAddr, boing, sizeof(boing));  
    VirtualProtect(lpAddr, 13, oldProtect, &oldProtect);

    return TRUE;
}

DWORD DoHooking()
{
    LPVOID lpAddr = (LPVOID)GetProcAddress(GetModuleHandle("kernel32"), "WriteProcessMemory");
    PlaceHook(lpAddr, &hWriteProcessMemory, OrgWriteProcMem);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved)
{
    switch (fdwReason)
    {
    case DLL_PROCESS_ATTACH:
        DoHooking();  
        break;
    }
    return TRUE;
}
