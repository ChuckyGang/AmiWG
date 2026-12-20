/*
 * main.c - AmiWG entry point: CPU check, a bigger stack, then the
 * Shell command (cli.c) or, started from Workbench, the window (gui.c).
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
#include "locale_support.h"

const char amiwg_ver[] = AMIWG_VERSTRING;

struct ExecBase   *SysBase;
struct DosLibrary *DOSBase = NULL;
struct WBStartup  *WBStartupMsg = NULL;

extern LONG cli_main(void);
extern LONG gui_main(void);

static LONG run(void)
{
	LONG rc;
	LocaleOpen();
	rc = WBStartupMsg ? gui_main() : cli_main();
	LocaleClose();
	return rc;
}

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
	DOSBase = (struct DosLibrary *)OpenLibrary((CONST_STRPTR)"dos.library", 37);
	if (!DOSBase) return RETURN_FAIL;
	if (!(SysBase->AttnFlags & AFF_68020)) {
		if (!WBStartupMsg) PutStr((CONST_STRPTR)"AmiWG needs a 68020 or better (68040/68060 recommended).\n");
		CloseLibrary((struct Library *)DOSBase);
		return RETURN_FAIL;
	}
	me = FindTask(NULL);
	if ((ULONG)me->tc_SPUpper - (ULONG)me->tc_SPLower >= OWN_STACK_SIZE ||
	    !(stk = (UBYTE *)AllocMem(OWN_STACK_SIZE, MEMF_PUBLIC))) {
		rc = run();
	} else {
		sss.stk_Lower   = stk;
		sss.stk_Upper   = (ULONG)(stk + OWN_STACK_SIZE);
		sss.stk_Pointer = (APTR)sss.stk_Upper;
		rc = RunOnStack(&sss, run);
		FreeMem(stk, OWN_STACK_SIZE);
	}
	CloseLibrary((struct Library *)DOSBase);
	return (int)rc;
}
