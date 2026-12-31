const MONTH_SHORT = [
	'Jan',
	'Feb',
	'Mar',
	'Apr',
	'May',
	'Jun',
	'Jul',
	'Aug',
	'Sep',
	'Oct',
	'Nov',
	'Dec'
];

function formatFullDate(d: Date): string {
	return `${MONTH_SHORT[d.getMonth()]} ${d.getDate()}, ${d.getFullYear()}`;
}

export function parseTimestampMs(iso?: string): number {
	if (!iso) return 0;
	const ms = Date.parse(iso);
	return Number.isFinite(ms) ? ms : 0;
}

export function formatRelativeTime(iso?: string): string {
	const ms = parseTimestampMs(iso);
	if (!ms) return '';
	const diffSec = Math.round((Date.now() - ms) / 1000);
	if (diffSec < 45) return 'just now';
	const diffMin = Math.round(diffSec / 60);
	if (diffMin < 60) return `${diffMin}m ago`;
	const diffHr = Math.round(diffMin / 60);
	if (diffHr < 24) return `${diffHr}h ago`;
	const diffDay = Math.round(diffHr / 24);
	if (diffDay < 30) return `${diffDay}d ago`;
	const d = new Date(ms);
	if (d.getFullYear() === new Date().getFullYear()) {
		return `${MONTH_SHORT[d.getMonth()]} ${d.getDate()}`;
	}
	return formatFullDate(d);
}

export function formatDateGroup(iso?: string): string {
	const ms = parseTimestampMs(iso);
	if (!ms) return 'Unknown date';
	const d = new Date(ms);
	const now = new Date();
	const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
	const startDate = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
	const dayDelta = Math.round((startToday - startDate) / 86_400_000);
	if (dayDelta === 0) return 'Today';
	if (dayDelta === 1) return 'Yesterday';
	return formatFullDate(d);
}
