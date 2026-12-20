#pragma once
#include <math.h>
#include <stdbool.h>

// Bound guest work and the reply, including for corrupt input.
enum { EKDeckSteps = 8, EKDeckLimit = 16 };
static inline bool EKDeckInput(double width, double height, unsigned long count)
{
    return width > 0 && width <= 8192 && height > 0 && height <= 8192 && count && count <= EKDeckLimit;
}

static inline bool EKDeckValid(double width, double focus, unsigned long index,
                               double center, double scale, double alpha)
{
    return fabs(center) <= width * (EKDeckLimit + 1) && scale >= 0.1 && scale <= 1 &&
           (alpha == -1 || (alpha >= 0 && alpha <= 1)) &&
           (fabs(focus - index) > 0.01 || fabs(center - width/2) < width/2);
}
