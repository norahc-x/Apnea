#include "../../sleep/sleep_engine.h"
#include "../../common/errors.h"
#include "../../common/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv, char **envp)
{
    (void)argc; (void)argv; (void)envp;

    printf("[sleeper] PID=%d  PRE-SLEEP window: 10s readable\n", getpid());
    fflush(stdout);
    sleep(10);

    printf("[sleeper] entering encrypted sleep (30s)...\n");
    fflush(stdout);
    apn_error_t ret = apn_sleep_cycle_self(30, 0);
    if (ret != APN_OK)
    {
        fprintf(stderr, "[sleeper] cycle_self returned %s (%d)\n",
                apn_strerror(ret), ret);
        return 1;
    }

    printf("[sleeper] woke up  POST-SLEEP window: 10s readable\n");
    fflush(stdout);
    sleep(10);

    return 0;
}
