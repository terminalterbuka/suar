<script lang="ts" module>
	import { type VariantProps, tv } from 'tailwind-variants';
	import { cn, type WithElementRef } from '$lib/utils.js';
	import type { HTMLSelectAttributes } from 'svelte/elements';

	export const selectVariants = tv({
		base: 'truncate rounded-md border border-input bg-background py-0 text-foreground transition-colors hover:border-ring/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 [&>option]:bg-background [&>option]:text-foreground',
		variants: {
			size: {
				xs: 'h-7 px-2 text-xs leading-[26px]',
				sm: 'h-8 px-2.5 text-xs leading-[30px]',
				md: 'h-9 w-full px-3 text-sm leading-[34px] shadow-xs'
			}
		},
		defaultVariants: {
			size: 'sm'
		}
	});

	export type SelectSize = VariantProps<typeof selectVariants>['size'];

	export type SelectProps = Omit<WithElementRef<HTMLSelectAttributes, HTMLSelectElement>, 'size'> & {
		size?: SelectSize;
		wrapperClass?: string;
	};
</script>

<script lang="ts">
	let {
		class: className,
		wrapperClass,
		size = 'sm',
		value = $bindable(),
		ref = $bindable(null),
		children,
		...restProps
	}: SelectProps = $props();
</script>

<select
	bind:this={ref}
	bind:value
	data-slot="select"
	class={cn(selectVariants({ size }), wrapperClass, className)}
	{...restProps}
>
	{@render children?.()}
</select>
