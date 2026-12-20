/*
 * main.c - AmiWG entry point: CPU check, a bigger stack, then the
 * command line in amiwg.c.
 *
 * AmigaOS 3.x, 68020 or better (040/060 recommended). Bartman
 * m68k-amiga-elf-gcc, -nostdlib: support/gcc8_c_support.c has _start.
 */
#include <exec/types.h>
#include <exec/execbase.h>
#include <exec/memory.h>
#include <exec/tasks.h>
#include <dos/dos.h>
#include <workbench/startup.h>
#include <proto/exec.h>
#include <proto/dos.h>

#include "version.h"

const char amiwg_ver[] = AMIWG_VERSTRING;

struct ExecBase   *SysBase;
struct DosLibrary *DOSBase = NULL;
struct WBStartup  *WBStartupMsg = NULL;

extern LONG amiwg_main(void);

/* X25519 and the config parser want more than a Shell's 4 KB. */
#define OWN_STACK_SIZE (32UL * 1024UL)
extern LONG RunOnStack(struct StackSwapStruct *sss, LONG (*fn)(void));

int main(void)
{
	struct StackSwapStruct sss;
	struct Task *me;
	UBYTE *stk;
	LONG rc;
	volatile char keep = amiwg_ver[0];
	(void)keep;

	SysBase = *((struct ExecBase **)4UL);
	if (WBStartupMsg) return RETURN_FAIL;          /* Shell only for now */
	DOSBase = (struct DosLibrary *)OpenLibrary((CONST_STRPTR)"dos.library", 37);
	if (!DOSBase) return RETURN_FAIL;
	if (!(SysBase->AttnFlags & AFF_68020)) {
		PutStr((CONST_STRPTR)"AmiWG needs a 68020 or better (68040/68060 recommended).\n");
		CloseLibrary((struct Library *)DOSBase);
		return RETURN_FAIL;
	}
	me = FindTask(NULL);
	if ((ULONG)me->tc_SPUpper - (ULONG)me->tc_SPLower >= OWN_STACK_SIZE ||
	    !(stk = (UBYTE *)AllocMem(OWN_STACK_SIZE, MEMF_PUBLIC))) {
		rc = amiwg_main();
	} else {
		sss.stk_Lower   = stk;
		sss.stk_Upper   = (ULONG)(stk + OWN_STACK_SIZE);
		sss.stk_Pointer = (APTR)sss.stk_Upper;
		rc = RunOnStack(&sss, amiwg_main);
		FreeMem(stk, OWN_STACK_SIZE);
	}
	CloseLibrary((struct Library *)DOSBase);
	return (int)rc;
}
