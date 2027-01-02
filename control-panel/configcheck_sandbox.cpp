#include "configcheckfilter.h"

#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 3 || argv[1][0] != '/' || argv[2][0] != '/' || !ConfigCheckFilter::apply())
        return 125;
    char configFlag[] = "-config";
    char checkFlag[] = "-check";
    char *arguments[] = {argv[1], configFlag, argv[2], checkFlag, nullptr};
    execv(argv[1], arguments);
    return 125;
}
