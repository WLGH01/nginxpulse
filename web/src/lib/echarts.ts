import * as echarts from 'echarts/core'
import { LineChart, BarChart, PieChart } from 'echarts/charts'
import {
  GridComponent,
  TooltipComponent,
  LegendComponent,
  DataZoomComponent,
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

echarts.use([
  LineChart,
  BarChart,
  PieChart,
  GridComponent,
  TooltipComponent,
  LegendComponent,
  DataZoomComponent,
  CanvasRenderer,
])

export { echarts }

export function chartColors(isDark: boolean) {
  return {
    text: isDark ? '#a1a1aa' : '#52525b',
    axisLine: isDark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.08)',
    splitLine: isDark ? 'rgba(255,255,255,0.05)' : 'rgba(0,0,0,0.05)',
    tooltipBg: isDark ? 'rgba(17,17,20,0.95)' : 'rgba(255,255,255,0.96)',
    tooltipBorder: isDark ? 'rgba(255,255,255,0.12)' : 'rgba(0,0,0,0.1)',
    tooltipText: isDark ? '#fafafa' : '#09090b',
  }
}
