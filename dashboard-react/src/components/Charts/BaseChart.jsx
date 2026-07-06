import React, { useEffect, useRef } from 'react';
import Chart from 'chart.js/auto';

const BaseChart = ({ type, data, options, title }) => {
    const chartRef = useRef(null);
    const chartInstance = useRef(null);

    useEffect(() => {
        // Only create the chart if it doesn't exist yet
        if (!chartInstance.current) {
            const ctx = chartRef.current.getContext('2d');
            chartInstance.current = new Chart(ctx, {
                type,
                data: JSON.parse(JSON.stringify(data)), // Deep copy initial data
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    ...options
                }
            });
        } else {
            // Update the existing chart instance smoothly
            chartInstance.current.data.labels = data.labels;
            chartInstance.current.data.datasets = data.datasets;
            chartInstance.current.update("none");
        }
    }, [data]);

    // Separate useEffect for unmounting
    useEffect(() => {
        return () => {
            if (chartInstance.current) {
                chartInstance.current.destroy();
                chartInstance.current = null;
            }
        };
    }, []);

    return (
        <div className="chart-card">
            <h3>{title}</h3>
            <div style={{ height: '300px', position: 'relative' }}>
                <canvas ref={chartRef}></canvas>
            </div>
        </div>
    );
};

export default BaseChart;
