/* The two programs of build-thumb-library.sh. OTHER_PROGRAM puts code and data of its own before the library's. */
typedef unsigned int u32;
u32 record_event(u32, u32);
u32 poll_device(u32);
u32 label_length(u32);
u32 label_twice(u32);
u32 poll_twice(u32);
u32 mix_words(u32, u32);
void set_total(u32);

volatile u32 sink;

#ifdef OTHER_PROGRAM
u32 samples[37] = {3, 1, 4, 1, 5};
__attribute__((noinline)) u32 smooth(u32 seed)
{
    for (u32 i = 1; i < 36; i++)
        samples[i] = (samples[i - 1] + samples[i + 1] + seed) / 3;
    return samples[seed % 37];
}
#endif

void _start(void)
{
#ifdef OTHER_PROGRAM
    sink = smooth(11);
#endif
    set_total(mix_words(sink, 9));
    sink = record_event(2, 3) + poll_device(1);
    sink = label_length(sink) + label_twice(4) + poll_twice(8);
    for (;;)
        ;
}
