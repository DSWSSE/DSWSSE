#include "Client.h"
#include <cassert>
#include <iostream>

void testSingle();
void testBoolean();
void testUpdate();

int main() {
    assert(getOptimalBloomFilterSize(524288)==4728);
    testSingle();
    testBoolean();
    testUpdate();
    std::cout<<"Flow tests passed\n";
}
