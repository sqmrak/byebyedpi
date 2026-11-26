#ifndef BYE_MOTION_H
#define BYE_MOTION_H

#ifdef __cplusplus
extern "C" {
#endif

/* the curves of the interface. time and progress are fractions of the duration,
   and the progress of a spring passes 1. every bezier curve starts and ends at
   rest, so no move opens with a jump or stops against a wall; the ends of the
   springs are at rest as well. */
typedef enum bye_motion_curve {
    /* a view that arrives: it gathers speed gently and then settles for a long time */
    BYE_MOTION_ENTER,
    /* a view that leaves: an even ease in and out */
    BYE_MOTION_EXIT,
    /* a card that goes away: a soft start, then it leaves and settles at the edge */
    BYE_MOTION_DISMISS,
    /* popups and sheets: a soft start and a long settle in, an ease that picks
       up speed late out */
    BYE_MOTION_POPUP_ENTER,
    BYE_MOTION_POPUP_EXIT,
    /* rows and cards that change place */
    BYE_MOTION_LIST_MOVE,
    /* a spring that overshoots by a tenth and settles in one swing */
    BYE_MOTION_SPRING,
    /* the loose spring of a sticker or a released button: two visible wobbles */
    BYE_MOTION_WOBBLE,
    /* a thumb that settles with a barely visible overshoot */
    BYE_MOTION_SETTLE
} bye_motion_curve;

/* seconds, zero for a curve that does not exist */
double bye_motion_duration(bye_motion_curve curve);
/* the progress at a time between 0 and 1, exactly 0 at 0 and exactly 1 at 1. a
   time outside the range or not a number is held to its end */
double bye_motion_progress(bye_motion_curve curve, double time);

#ifdef __cplusplus
}
#endif

#endif
