#include "Client.h"
#include "VolDP.h"
#include <algorithm>
#include <cmath>

namespace ds {
using namespace std;

// Fixed-size block experiment matching difference.py. An independent sign
// and exponential magnitude give Laplace(0, 2/epsilon). Count leading zero
// words instead of clipping the tail at the precision of a uniform double.
size_t volDPPadding(Random& rng) {
    constexpr double epsilon = 0.2, shift = 883.0;
    double logTail = 0;
    uint32_t x;
    while ((x=rng())==0) logTail += 32*log(2.0);
    logTail -= log(ldexp(double(x)+0.5,-32));
    double magnitude = (2.0/epsilon)*logTail;
    double noise = (rng()&1) ? magnitude : -magnitude;
    return static_cast<size_t>(max(0.0,ceil(shift+noise)));
}
} // namespace ds
